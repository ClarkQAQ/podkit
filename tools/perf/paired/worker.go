package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type job struct {
	Name   string `json:"name"`
	Script string `json:"script"`
	Want   string `json:"want"`
}

type worker struct {
	Path   string `json:"path"`
	Host   string `json:"host"`
	Guest  string `json:"guest"`
	Go     string `json:"goVersion"`
	SHA256 string `json:"sha256"`
	Native bool   `json:"nativeLinux,omitempty"`
	Checks []job  `json:"checks"`
}

func describe(path, guest string) (worker, error) {
	if i := strings.LastIndexByte(path, '@'); i >= 0 {
		if arch := strings.TrimPrefix(path[i+1:], "linux/"); arch == "amd64" || arch == "arm64" {
			path, guest = path[:i], arch
		}
	}
	guest = strings.TrimPrefix(guest, "linux/")
	if guest != "amd64" && guest != "arm64" {
		return worker{}, fmt.Errorf("unknown guest architecture %q", guest)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return worker{}, err
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return worker{}, fmt.Errorf("read Go worker %s: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return worker{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return worker{}, err
	}
	var system, arch string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "GOOS":
			system = setting.Value
		case "GOARCH":
			arch = setting.Value
		}
	}
	return worker{Path: path, Guest: "linux/" + guest, Host: system + "/" + arch,
		Go: info.GoVersion, SHA256: fmt.Sprintf("%x", h.Sum(nil))}, nil
}

// The embedded suite hashes the arm64 binaries. Substitute only the
// corresponding pinned Alpine 3.24.4 x86_64 hashes when changing guest ISA.
func guestChecks(checks []job, guest string) []job {
	const arm = "97d52efa149563c8d886e3670e2496d4140d3c54138017afd3a105e0397fae2e  /bin/busybox\nb73e829e29dea36a4ee916c053ce39182fe76f345ab9a8abff0ab9a1ee422f65  /sbin/apk"
	const amd = "01a989eb4d1d04b0d146c790ac536abd88f374ec74a2e110c58910b840d42045  /bin/busybox\n11618d6b74dd157d1e42e6d946815fb205dd74889560a55fc4a20ce2db18ed40  /sbin/apk"
	out := slices.Clone(checks)
	for i, j := range out {
		if guest == "linux/amd64" && j.Script == "sha256sum /bin/busybox /sbin/apk" && j.Want == arm {
			out[i].Want = amd
		}
	}
	return out
}

type result map[string]float64

func (v result) validate(jobs []job, native bool) error {
	for _, j := range jobs {
		if !(v[j.Name] > 0) {
			return fmt.Errorf("missing or nonpositive workload time: %s", j.Name)
		}
	}
	if native {
		if v["nativeLinux"] != 1 {
			return fmt.Errorf("worker did not acknowledge native Linux execution")
		}
		return nil
	}
	if v["jitFailed"] != 0 {
		return fmt.Errorf("invalid jitFailed count: %g", v["jitFailed"])
	}
	for _, key := range []string{"native", "interpreted", "jitCompiled"} {
		n, ok := v[key]
		if !ok {
			return fmt.Errorf("missing %s count", key)
		}
		if n < 0 || math.Trunc(n) != n || key != "interpreted" && n == 0 {
			return fmt.Errorf("invalid %s count: %g", key, n)
		}
	}
	return nil
}

func (w worker) run(ctx context.Context, dir string, jobs []job) (result, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.Path)
	if w.Native {
		cmd.Args = append(cmd.Args, "--native")
	}
	cmd.Env = append(os.Environ(), "PODKIT_BENCH_PLATFORM="+w.Guest, "BENCH_CACHE="+dir)
	var stdin, stderr bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(jobs); err != nil {
		return nil, err
	}
	cmd.Stdin, cmd.Stderr = &stdin, &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(out)
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ready, readErr := r.ReadString('\n')
	boot := float64(time.Since(start)) / 1e6
	raw, err := io.ReadAll(r)
	exitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if exitErr != nil {
		return nil, fmt.Errorf("%w: %s", exitErr, strings.TrimSpace(stderr.String()))
	}
	if readErr != nil || strings.TrimSpace(ready) != "READY" {
		return nil, fmt.Errorf("expected READY, received %q", ready)
	}
	if err != nil {
		return nil, err
	}
	var v result
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("decode worker result: %w", err)
	}
	if err := v.validate(jobs, w.Native); err != nil {
		return nil, err
	}
	v["boot"], v["cacheFiles"], v["cacheBytes"] = boot, 0, 0
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		v["cacheFiles"]++
		v["cacheBytes"] += float64(info.Size())
		return nil
	})
	return v, err
}
