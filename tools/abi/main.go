// Command abi collects Linux guest observations or compares them to native runs.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/tools/abi/internal/diff"
	"github.com/ClarkQAQ/podkit/tools/abi/internal/report"
)

// CAP_DAC_READ_SEARCH, CAP_SETGID, CAP_SETUID, CAP_SYS_MODULE, CAP_SYS_CHROOT, CAP_SYS_PACCT,
// CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_NICE, CAP_SYS_TIME, CAP_SYS_TTY_CONFIG and CAP_SYSLOG.
const mountCaps uint64 = 1<<2 | 1<<6 | 1<<7 | 1<<16 | 1<<18 | 1<<20 | 1<<21 | 1<<22 | 1<<23 | 1<<25 | 1<<26 | 1<<34

type options struct {
	out, reference, arch    string
	kernelDir, appendArgs   string
	interpret, mountProfile bool
	bpfDisabled             uint
	timeout                 time.Duration
}

func main() {
	var opts options
	flag.StringVar(&opts.out, "out", "", "directory for guest reports, probes and comparisons")
	flag.StringVar(&opts.reference, "compare", "", "compare existing guest reports with native JSON files in this directory")
	flag.StringVar(&opts.kernelDir, "kernel-dir", "", "boot arm64/Image or amd64/vmlinuz with QEMU to populate -compare before comparing")
	flag.StringVar(&opts.appendArgs, "append", "", "additional Linux kernel parameters for -kernel-dir")
	flag.StringVar(&opts.arch, "arch", "both", "guest architecture (arm64, amd64 or both)")
	flag.BoolVar(&opts.mountProfile, "mount-profile", false, "run additional privileged checks in a separate disposable guest")
	flag.BoolVar(&opts.interpret, "interpreter", false, "collect guest observations without JIT")
	flag.UintVar(&opts.bpfDisabled, "unprivileged-bpf-disabled", 0, "guest collection only: kernel.unprivileged_bpf_disabled (0, 1 or 2)")
	flag.DurationVar(&opts.timeout, "timeout", time.Minute, "build and execution timeout per architecture")
	flag.Parse()
	if flag.NArg() != 0 || opts.out == "" || opts.timeout <= 0 || opts.interpret && opts.reference != "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := opts.run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (o options) run(ctx context.Context) error {
	if o.bpfDisabled > 2 || o.bpfDisabled != 0 && o.reference != "" {
		return errors.New("-unprivileged-bpf-disabled accepts 0, 1 or 2 during guest collection only")
	}
	if o.appendArgs != "" && o.kernelDir == "" {
		return errors.New("-append requires -kernel-dir")
	}
	if o.kernelDir != "" && o.reference == "" {
		return errors.New("-kernel-dir requires -compare")
	}
	arches := []string{o.arch}
	switch o.arch {
	case "both":
		arches = []string{"arm64", "amd64"}
	case "arm64", "amd64":
	default:
		return fmt.Errorf("unknown architecture %q", o.arch)
	}
	if o.reference == "" {
		if err := os.MkdirAll(o.out, 0755); err != nil {
			return err
		}
	} else if o.kernelDir != "" {
		if err := os.MkdirAll(o.reference, 0755); err != nil {
			return err
		}
		out, err := os.Stat(o.out)
		if err != nil {
			return err
		}
		ref, err := os.Stat(o.reference)
		if err != nil {
			return err
		}
		if os.SameFile(out, ref) {
			return errors.New("Linux references would overwrite guest reports: use separate -out and -compare directories")
		}
	}
	var result error
	for _, arch := range arches {
		var err error
		if o.reference == "" {
			err = o.collect(ctx, arch)
		} else if o.kernelDir != "" {
			err = o.bootLinux(ctx, arch)
		}
		if err == nil && o.reference != "" {
			err = o.compare(arch)
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", arch, err))
		}
	}
	return result
}

func buildLinux(ctx context.Context, arch, name, path string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", path, "github.com/ClarkQAQ/podkit/tools/abi/testdata/"+name)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOAMD64=v1", "GOARM64=v8.0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build %s: %w: %s", name, err, msg)
	}
	return os.ReadFile(path)
}

func (o options) collect(ctx context.Context, arch string) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	code, err := buildLinux(ctx, arch, "probe", filepath.Join(o.out, "probe-"+arch))
	if err != nil {
		return err
	}
	r, err := o.guest(ctx, arch, code)
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(o.out, arch+".json"), r); err != nil {
		return err
	}
	fmt.Printf("%s %s: %d observations, uname release %q, Linux %s target=%t, no native comparison\n",
		r.Platform, r.Source, len(r.Checks), r.Checks["kernel.release"].Value, diff.Target, diff.OnTarget(r))
	return nil
}

func (o options) guest(ctx context.Context, arch string, code []byte) (report.Report, error) {
	source := "podkit-jit"
	if o.interpret {
		source = "podkit-interpreter"
	}
	stdout, err := o.runGuest(ctx, arch, code, source, 0)
	if err != nil {
		return report.Report{}, err
	}
	r, err := decodeProbe(stdout, code, source, "linux/"+arch)
	if err != nil || !o.mountProfile {
		return r, err
	}
	data, err := o.runGuest(ctx, arch, code, "mount-profile", mountCaps)
	if err != nil {
		return r, err
	}
	return r, mergeMountChecks(r, data)
}

func mergeMountChecks(r report.Report, data []byte) error {
	var extra map[string]report.Result
	if err := json.Unmarshal(data, &extra); err != nil {
		return err
	}
	if extra["context.mounts.effective"].Value != fmt.Sprint(mountCaps) {
		return errors.New("mount profile did not run with the expected capabilities")
	}
	for key, result := range extra {
		if _, exists := r.Checks[key]; exists {
			return fmt.Errorf("duplicate mount observation %q", key)
		}
		r.Checks[key] = result
	}
	return diff.Validate(r)
}

func (o options) runGuest(ctx context.Context, arch string, code []byte, mode string, caps uint64) ([]byte, error) {
	fs := vfs.New()
	if err := fs.WriteFile("/probe", code, 0755); err != nil {
		return nil, err
	}
	if o.mountProfile && mode == "mount-profile" {
		if err := fs.WriteFile("/.podkit-abi-mounts", []byte(fmt.Sprint(caps)), 0600); err != nil {
			return nil, err
		}
	}
	k, err := linux.New(ctx, fs, linux.Options{
		Platform: "linux/" + arch, CPUs: 2, Interpret: o.interpret, UnprivilegedBPFDisabled: uint8(o.bpfDisabled),
	})
	if err != nil {
		return nil, err
	}
	defer k.Close()
	p, err := k.Spawn(ctx, linux.Command{Path: "/probe", Args: []string{mode}, Capabilities: caps})
	if err != nil {
		return nil, err
	}
	defer p.Close()
	p.Stdin.Close()
	status, err := p.Wait()
	stdout, stderr := p.Output()
	if err != nil || status != (linux.Exit{}) || len(stderr) != 0 {
		return nil, fmt.Errorf("guest probe %s exit %+v: %v stderr=%q", mode, status, err, stderr)
	}
	return stdout, nil
}

func decodeProbe(data, code []byte, source, platform string) (report.Report, error) {
	var r report.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return r, err
	}
	if r.Source != source || r.Platform != platform || r.ProbeSHA256 != fmt.Sprintf("%x", sha256.Sum256(code)) {
		return r, errors.New("unexpected probe source, platform or ELF hash")
	}
	return r, diff.Validate(r)
}

func writeJSON(path string, data any) error {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}
