// Command shell executes a JSON list of timed shell workloads for the paired CPU benchmark.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

type workload struct{ Name, Script, Want string }

func run() error {
	var jobs []workload
	if err := json.NewDecoder(os.Stdin).Decode(&jobs); err != nil {
		return err
	}
	platform := os.Getenv("PODKIT_BENCH_PLATFORM")
	if platform == "" {
		platform = podkit.LinuxARM64
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if len(os.Args) == 2 && os.Args[1] == "--native" {
		if runtime.GOOS != "linux" || platform != "linux/"+runtime.GOARCH {
			return fmt.Errorf("native comparison requires a matching Linux host for %s", platform)
		}
		values := map[string]any{"nativeLinux": 1}
		if err := measure(jobs, values, func(script string) (string, error) {
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
			cmd.Dir = "/"
			cmd.Env = []string{"HOME=/root", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
			out, err := cmd.Output()
			return strings.TrimSpace(string(out)), err
		}); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(values)
	}
	root, err := testguest.ReaderFor(platform)
	if err != nil {
		return err
	}
	cfg := podkit.Config{Platform: platform, RootFS: root, MemoryMiB: 256, CPUs: 1}
	if runtime.GOARCH == "amd64" && platform == podkit.LinuxARM64 {
		cfg.JITCacheDir = os.Getenv("BENCH_CACHE")
	}
	vm, err := podkit.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer vm.Close()
	run := func(script string) (string, error) {
		r, err := vm.Exec(ctx, podkit.Command{Path: "/bin/sh", Args: []string{"-c", script}, User: "root"}, nil)
		if err != nil {
			return "", err
		}
		if r.ExitCode != 0 {
			return "", fmt.Errorf("guest exit %d: %s", r.ExitCode, r.Stderr)
		}
		return strings.TrimSpace(string(r.Stdout)), nil
	}
	values := map[string]any{}
	if err := measure(jobs, values, run); err != nil {
		return err
	}
	stats := vm.Stats()
	if stats.Native == 0 || stats.Blocks == 0 {
		return fmt.Errorf("no native blocks")
	}
	values["jitCompiled"] = stats.Compiled
	values["compileNanos"] = stats.CompileNanos
	values["blocks"] = stats.Blocks
	values["native"] = stats.Native
	values["interpreted"] = stats.Interpreted
	// The paired runner collects disk usage after each worker exits.
	if dir := os.Getenv("BENCH_CACHE"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(values)
}

func measure(jobs []workload, values map[string]any, run func(string) (string, error)) error {
	v, err := run("cat /etc/alpine-release")
	if err != nil {
		return err
	}
	if v != "3.24.4" {
		return fmt.Errorf("unexpected Alpine version %q", v)
	}
	fmt.Println("READY")
	for _, j := range jobs {
		start := time.Now()
		got, err := run(j.Script)
		if err != nil {
			return err
		}
		if got != j.Want {
			return fmt.Errorf("%s produced %q, expected %q", j.Name, got, j.Want)
		}
		values[j.Name] = float64(time.Since(start)) / 1e6
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("go version %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
