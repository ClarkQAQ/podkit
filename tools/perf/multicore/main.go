// Command multicore compares the same multithreaded ELF on one and N vCPUs.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type sample struct {
	WallMS, HostCPUs    float64
	Native, Interpreted uint64
}

type pair struct{ Single, Multi sample }

type report struct {
	Guest, Host                          string
	CPUs, HostLimit, Threads, Iterations int
	Interpreter, Auto                    bool
	Checksum, TotalIterations            uint64
	Pairs                                []pair
	MedianSpeedup                        float64
}

func buildGuest(ctx context.Context, arch string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "podkit-cpu-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "guest")
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags=-E _start -s -w", "-o", out, "github.com/ClarkQAQ/podkit/tools/perf/multicore/testdata")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if stderr, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build %s guest: %w: %s", arch, err, stderr)
	}
	return os.ReadFile(out)
}

func checksum(threads, iterations int) uint64 {
	var sum uint64
	for i := range threads {
		x := uint64(i + 1)
		for range iterations {
			x ^= x << 13
			x ^= x >> 7
			x ^= x << 17
		}
		sum += x
	}
	return sum
}

func (r *report) measure(ctx context.Context, k *linux.Kernel) (sample, error) {
	var input [16]byte
	le := binary.LittleEndian
	le.PutUint64(input[:], uint64(r.Iterations))
	le.PutUint64(input[8:], uint64(r.Threads))
	before := k.Stats()
	host := cpuTime()
	begin := time.Now()
	p, err := k.Spawn(ctx, linux.Command{Path: "/compute"})
	if err != nil {
		return sample{}, err
	}
	defer p.Close()
	if _, err := p.Stdin.Write(input[:]); err != nil {
		return sample{}, err
	}
	p.Stdin.Close()
	exit, err := p.Wait()
	elapsed := time.Since(begin)
	cpu := cpuTime() - host
	after := k.Stats()
	output, stderr := p.Output()
	if err != nil || exit != (linux.Exit{}) || len(output) != 8 || le.Uint64(output) != r.Checksum || len(stderr) != 0 {
		return sample{}, fmt.Errorf("%s cpus=%d exit=%+v err=%v stdout=%x stderr=%q want=%#x", r.Guest, k.CPUs, exit, err, output, stderr, r.Checksum)
	}
	return sample{float64(elapsed) / 1e6, float64(cpu) / float64(elapsed), after.Native - before.Native, after.Interpreted - before.Interpreted}, nil
}

func (r *report) run(ctx context.Context) error {
	if r.Guest != "arm64" && r.Guest != "amd64" || r.CPUs < 0 || r.Threads < 0 || r.Iterations < 1 || len(r.Pairs) == 0 {
		return fmt.Errorf("expected arm64 or amd64, nonnegative CPU and thread counts, positive iterations and pairs")
	}
	r.Host, r.HostLimit = runtime.GOOS+"/"+runtime.GOARCH, runtime.GOMAXPROCS(0)
	r.Auto = r.CPUs == 0
	if r.Threads == 0 {
		r.Threads = r.CPUs
		if r.Auto {
			r.Threads = r.HostLimit
		}
	}
	r.TotalIterations = uint64(r.Threads) * uint64(r.Iterations)
	code, err := buildGuest(ctx, r.Guest)
	if err != nil {
		return err
	}
	r.Checksum = checksum(r.Threads, r.Iterations)
	var kernels [2]*linux.Kernel
	for i, cpus := range []int{1, r.CPUs} {
		fs := vfs.New()
		if err := fs.WriteFile("/compute", code, 0755); err != nil {
			return err
		}
		k, err := linux.New(ctx, fs, linux.Options{CPUs: cpus, Platform: "linux/" + r.Guest, Interpret: r.Interpreter})
		if err != nil {
			return err
		}
		defer k.Close()
		kernels[i] = k
		if _, err := r.measure(ctx, k); err != nil {
			return err
		}
	}
	r.CPUs = kernels[1].CPUs
	ratios := make([]float64, len(r.Pairs))
	for i := range r.Pairs {
		p := &r.Pairs[i]
		for j := range kernels {
			idx := (i + j) % 2
			s, err := r.measure(ctx, kernels[idx])
			if err != nil {
				return err
			}
			if idx == 0 {
				p.Single = s
			} else {
				p.Multi = s
			}
		}
		ratios[i] = p.Single.WallMS / p.Multi.WallMS
	}
	slices.Sort(ratios)
	r.MedianSpeedup = (ratios[(len(ratios)-1)/2] + ratios[len(ratios)/2]) / 2
	return nil
}

func main() {
	r := report{CPUs: 2}
	flag.StringVar(&r.Guest, "guest", "arm64", "guest architecture (arm64 or amd64)")
	flag.Func("cpus", "vCPUs compared with one vCPU (default 2, auto uses the VM default)", func(s string) error {
		if s == "auto" {
			r.CPUs = 0
			return nil
		}
		var err error
		r.CPUs, err = strconv.Atoi(s)
		return err
	})
	flag.IntVar(&r.Threads, "threads", 0, "guest threads in both runs (defaults to cpus)")
	flag.IntVar(&r.Iterations, "iterations", 1000000, "iterations per guest thread")
	flag.BoolVar(&r.Interpreter, "interpreter", false, "disable JIT")
	pairs := flag.Int("pairs", 5, "measured pairs after warm-up")
	timeout := flag.Duration("timeout", 5*time.Minute, "overall timeout")
	flag.Parse()
	r.Pairs = make([]pair, max(0, *pairs))
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err := r.run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
