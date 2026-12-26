package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/ClarkQAQ/podkit/tools/abi/internal/report"
)

// Linux's newc format uses 13 hex fields followed by a NUL-terminated
// pathname. Both the name and payload are padded to four-byte boundaries.
func initramfs(init, probe []byte) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	add := func(name string, mode, major, minor int, data []byte) {
		b.WriteString("070701")
		for _, field := range [...]int{b.Len(), mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0} {
			fmt.Fprintf(&b, "%08x", field)
		}
		b.WriteString(name)
		b.WriteByte(0)
		pad()
		b.Write(data)
		pad()
	}
	for _, name := range []string{"dev", "proc", "sys", "tmp"} {
		add(name, 0040755, 0, 0, nil)
	}
	add("dev/console", 0020600, 5, 1, nil)
	add("dev/null", 0020666, 1, 3, nil)
	add("init", 0100755, 0, 0, init)
	add("probe", 0100755, 0, 0, probe)
	add("TRAILER!!!", 0, 0, 0, nil)
	return b.Bytes()
}

func (o options) qemu(ctx context.Context, arch, image string) *exec.Cmd {
	binary, board, kernel, console := "x86_64", "q35", "vmlinuz", "ttyS0"
	accel, cpu := "tcg", "max"
	if arch == "arm64" {
		binary, board, kernel, console = "aarch64", "virt", "Image", "ttyAMA0"
		if runtime.GOOS == "darwin" && runtime.GOARCH == arch {
			accel, cpu = "hvf", "host"
		}
	}
	args := "console=" + console + " rdinit=/init panic=-1 random.trust_cpu=on loglevel=4"
	if o.mountProfile {
		args += fmt.Sprintf(" PODKIT_ABI_MOUNT_CAPS=%d", mountCaps)
	}
	if o.appendArgs != "" {
		args += " " + o.appendArgs
	}
	return exec.CommandContext(ctx, "qemu-system-"+binary,
		"-machine", board+",accel="+accel, "-cpu", cpu, "-smp", "2", "-m", "1024",
		"-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
		"-kernel", filepath.Join(o.kernelDir, arch, kernel), "-initrd", image, "-append", args)
}

func linuxReport(log, probe []byte, arch string) (report.Report, error) {
	data, err := probeOutput(log, "PODKIT")
	if err != nil {
		return report.Report{}, err
	}
	return decodeProbe(data, probe, "linux", "linux/"+arch)
}

func probeOutput(log []byte, marker string) ([]byte, error) {
	log = bytes.ReplaceAll(log, []byte("\r\n"), []byte("\n"))
	_, data, start := bytes.Cut(log, []byte("\n"+marker+"-START\n"))
	data, _, end := bytes.Cut(data, []byte("\n"+marker+"-END\n"))
	if !start || !end {
		return nil, fmt.Errorf("incomplete Linux probe output for %s", marker)
	}
	return data, nil
}

func (o options) bootLinux(ctx context.Context, arch string) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	probe, err := os.ReadFile(filepath.Join(o.out, "probe-"+arch))
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "podkit-abi-initrd-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	init, err := buildLinux(ctx, arch, "init", filepath.Join(dir, "init"))
	if err != nil {
		return err
	}
	image := filepath.Join(dir, "initramfs.cpio")
	if err := os.WriteFile(image, initramfs(init, probe), 0644); err != nil {
		return err
	}
	logPath := filepath.Join(o.reference, arch+".log")
	log, err := os.Create(logPath)
	if err != nil {
		return err
	}
	cmd := o.qemu(ctx, arch, image)
	cmd.Stdout, cmd.Stderr = log, log
	if err := errors.Join(cmd.Run(), log.Close(), ctx.Err()); err != nil {
		return fmt.Errorf("boot Linux (see %s): %w", logPath, err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		return err
	}
	r, err := linuxReport(data, probe, arch)
	if err != nil {
		return fmt.Errorf("%s: %w", logPath, err)
	}
	if o.mountProfile {
		extra, err := probeOutput(data, "PODKIT-MOUNTS")
		if err != nil {
			return fmt.Errorf("%s: %w", logPath, err)
		}
		if err := mergeMountChecks(r, extra); err != nil {
			return fmt.Errorf("%s: %w", logPath, err)
		}
	}
	return writeJSON(filepath.Join(o.reference, arch+".json"), r)
}
