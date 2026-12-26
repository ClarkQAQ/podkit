// Command paired runs the shell benchmark protocol in fresh host processes.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

//go:embed suite.json
var defaultSuite []byte

type suite struct {
	Jobs, Checks []job
}

type report struct {
	Mode      string            `json:"mode"`
	Rounds    int               `json:"rounds"`
	Bootstrap int               `json:"bootstrapSamples"`
	Jobs      []job             `json:"jobs"`
	Workers   map[string]worker `json:"workers"`
	Metrics   map[string]metric `json:"metrics"`
	Geomean   *geomean          `json:"geomean,omitempty"`
	Warmup    []map[string]any  `json:"warmup"`
	Raw       []map[string]any  `json:"rawMS"`
}

type options struct {
	worker, baseline, host, guest, baselineGuest, input string
	pairs                                               int
	native                                              bool
}

func loadSuite(path string) (suite, error) {
	var s suite
	data := defaultSuite
	if path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return s, err
		}
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, err
	}
	for _, jobs := range [][]job{s.Jobs, s.Checks} {
		if len(jobs) == 0 {
			return s, fmt.Errorf("expected nonempty jobs and checks")
		}
		used := map[string]bool{
			"round": true, "state": true, "host": true, "boot": true,
			"native": true, "interpreted": true, "blocks": true, "compileNanos": true, "nativeLinux": true,
			"jitCompiled": true, "jitFailed": true, "cacheFiles": true, "cacheBytes": true,
		}
		for _, j := range jobs {
			if j.Name == "" || j.Script == "" || used[j.Name] {
				return s, fmt.Errorf("invalid or duplicate job %q", j.Name)
			}
			used[j.Name] = true
		}
	}
	return s, nil
}

func (o options) run(ctx context.Context, dir string) (*report, error) {
	if o.pairs <= 0 {
		return nil, fmt.Errorf("pairs must be positive")
	}
	if o.native && (o.baseline != "" || o.baselineGuest != "") {
		return nil, fmt.Errorf("native comparison already supplies the baseline")
	}
	if o.worker == "" {
		if o.host == "" {
			o.host = runtime.GOARCH
		}
		o.worker = filepath.Join(dir, "worker")
		if runtime.GOOS == "windows" {
			o.worker += ".exe"
		}
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", o.worker, "github.com/ClarkQAQ/podkit/tools/perf/shell")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOARCH="+o.host)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("build worker: %w: %s", err, out)
		}
	}
	after, err := describe(o.worker, o.guest)
	if err != nil {
		return nil, err
	}
	_, arch, _ := strings.Cut(after.Host, "/")
	if o.host != "" && o.host != arch {
		return nil, fmt.Errorf("worker %s does not match host arch %s", after.Host, o.host)
	}
	s, err := loadSuite(o.input)
	if err != nil {
		return nil, err
	}
	r := &report{Mode: "current-only", Rounds: o.pairs, Bootstrap: bootstrapSamples, Jobs: s.Jobs, Workers: map[string]worker{"after": after}}
	order := []string{"after"}
	if o.native {
		if runtime.GOOS != "linux" || after.Host != after.Guest || after.Host != "linux/"+runtime.GOARCH {
			return nil, fmt.Errorf("native comparison requires a matching Linux host for %s", after.Guest)
		}
		before := after
		before.Native = true
		r.Workers["before"] = before
		r.Mode = "linux-native-paired"
		order = append(order, "before")
	} else if o.baseline != "" {
		if o.baselineGuest == "" {
			o.baselineGuest = after.Guest
		}
		before, err := describe(o.baseline, o.baselineGuest)
		if err != nil {
			return nil, err
		}
		r.Workers["before"] = before
		r.Mode = "live-paired"
		order = append(order, "before")
	}
	for _, label := range order {
		w := r.Workers[label]
		w.Checks = guestChecks(s.Checks, w.Guest)
		r.Workers[label] = w
		if _, err := w.run(ctx, filepath.Join(dir, label, "checks"), w.Checks); err != nil {
			return nil, fmt.Errorf("%s checks: %w", label, err)
		}
	}
	pairs := make([]pair, o.pairs)
	for i := 0; i <= o.pairs; i++ {
		slices.Reverse(order)
		fmt.Fprintf(os.Stderr, "round %d/%d, %s first\n", i, o.pairs, order[0])
		for _, state := range []string{"cold", "warm"} {
			jobs, cache := s.Jobs, state
			if state == "cold" {
				jobs, cache = []job{}, fmt.Sprintf("cold-%d", i)
			}
			for _, label := range order {
				w := r.Workers[label]
				v, err := w.run(ctx, filepath.Join(dir, label, cache), jobs)
				if err != nil {
					return nil, fmt.Errorf("round %d %s %s: %w", i, state, label, err)
				}
				row := make(map[string]any, len(v)+3)
				for name, value := range v {
					row[name] = value
				}
				row["round"], row["state"], row["host"] = i, state, label
				if i == 0 {
					r.Warmup = append(r.Warmup, row)
					continue
				}
				r.Raw = append(r.Raw, row)
				side := &pairs[i-1].after
				if label == "before" {
					side = &pairs[i-1].before
				}
				if *side == nil {
					*side = make(result)
				}
				(*side)[state+".boot"] = v["boot"]
				for _, j := range jobs {
					(*side)[state+"."+j.Name] = v[j.Name]
					(*side)["combined"] += v[j.Name]
				}
			}
		}
	}
	r.Metrics, r.Geomean = summarize(pairs, s.Jobs)
	return r, nil
}

func run() error {
	var o options
	flag.StringVar(&o.worker, "worker", "", "shell worker path[@linux/arch] (build if omitted)")
	flag.StringVar(&o.baseline, "baseline", "", "second worker path[@linux/arch] for a live comparison")
	flag.BoolVar(&o.native, "native", false, "compare with the same workloads running directly in a matching Alpine Linux environment")
	flag.StringVar(&o.host, "host", "", "current worker host architecture (arm64 or amd64)")
	flag.StringVar(&o.guest, "guest", "arm64", "current Linux guest architecture")
	flag.StringVar(&o.baselineGuest, "baseline-guest", "", "baseline Linux guest architecture (defaults to guest)")
	flag.StringVar(&o.input, "input", "", "JSON file overriding the embedded jobs and checks")
	flag.IntVar(&o.pairs, "pairs", 16, "measured rounds after warm-up")
	flag.Parse()
	dir, err := os.MkdirTemp("", "podkit-pairs-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r, err := o.run(ctx, dir)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
