package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Use the test binary as a real subprocess speaking the shell worker protocol.
func TestMain(m *testing.M) {
	if os.Getenv("PODKIT_PAIRED_TEST_WORKER") != "1" {
		os.Exit(m.Run())
	}
	var jobs []job
	if err := json.NewDecoder(os.Stdin).Decode(&jobs); err != nil || jobs == nil {
		panic("expected a JSON job array")
	}
	cache := filepath.Join(os.Getenv("BENCH_CACHE"), "profile")
	prev, _ := os.ReadFile(cache)
	if err := os.WriteFile(cache, append(prev, 1), 0600); err != nil {
		panic(err)
	}
	ms := 1.
	switch os.Getenv("PODKIT_BENCH_PLATFORM") {
	case "linux/arm64":
		ms = 2
	case "linux/amd64":
	default:
		panic("bad guest")
	}
	fmt.Println("READY")
	values := result{"native": 42, "interpreted": 0, "jitCompiled": 4}
	for _, j := range jobs {
		values[j.Name] = ms
	}
	if err := json.NewEncoder(os.Stdout).Encode(values); err != nil {
		panic(err)
	}
	os.Exit(0)
}

func TestPairedWorkers(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PODKIT_PAIRED_TEST_WORKER", "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	o := options{worker: path + "@linux/amd64", baseline: path, baselineGuest: "arm64", pairs: 2}
	r, err := o.run(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != "live-paired" || len(r.Warmup) != 4 || len(r.Raw) != 8 {
		t.Fatalf("invalid report: %+v", r)
	}
	after, before := r.Workers["after"], r.Workers["before"]
	if after.Host != runtime.GOOS+"/"+runtime.GOARCH || after.Guest != "linux/amd64" || before.Guest != "linux/arm64" ||
		after.Checks[0].Want == before.Checks[0].Want || after.Checks[1] != before.Checks[1] {
		t.Fatalf("unexpected worker checks: %+v", r.Workers)
	}
	for i, row := range r.Raw {
		round := 1 + i/4
		host := []string{"after", "before"}[(i/4+i%2)%2]
		state, size := "cold", 1
		if i%4 >= 2 {
			state, size = "warm", round+1
		}
		if row["round"] != round || row["host"] != host || row["state"] != state || row["cacheBytes"] != float64(size) {
			t.Fatalf("round order or cache reuse mismatch at %d: %+v", i, row)
		}
	}
	if m := r.Metrics["combined"]; m.AfterMS != 4 || m.BeforeMS != 8 || m.CI95 != [2]float64{2, 2} || r.Geomean.Speedup != 2 {
		t.Fatalf("combined=%+v, geomean=%+v", m, r.Geomean)
	}
	o.baseline = ""
	r, err = o.run(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != "current-only" || len(r.Raw) != 4 || r.Geomean != nil || r.Metrics["warm.sort"].AfterMS != 1 {
		t.Fatalf("expected only current measurements: %+v", r)
	}
	data, err := json.Marshal(r.Metrics)
	if err != nil || strings.Contains(string(data), "speedup") || strings.Contains(string(data), "beforeMS") || strings.Contains(string(data), "ci95") {
		t.Fatalf("unpaired metrics: %s, %v", data, err)
	}
}

func TestSuiteOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.json")
	data := `{"jobs":[{"name":"custom","script":"true"}],"checks":[{"name":"check","script":"true"}]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := loadSuite(path)
	if err != nil || len(s.Jobs) != 1 || s.Jobs[0].Name != "custom" || len(s.Checks) != 1 {
		t.Fatalf("custom suite: %+v, %v", s, err)
	}
	if _, err := loadSuite(path + ".missing"); err == nil {
		t.Fatal("missing input silently used the embedded suite")
	}
}

func TestPairedBootstrap(t *testing.T) {
	var pairs []pair
	for i := 1.; i < 6; i++ {
		pairs = append(pairs, pair{
			before: result{"cold.boot": 3, "warm.boot": 3, "warm.a": 2 * i, "warm.b": 1, "combined": 2*i + 1},
			after:  result{"cold.boot": 1, "warm.boot": 1, "warm.a": 1, "warm.b": i, "combined": i + 1},
		})
	}
	metrics, g := summarize(pairs, []job{{Name: "a"}, {Name: "b"}})
	if metrics["warm.a"].Speedup != 6 || metrics["warm.b"].AfterCI != [2]float64{1, 5} || metrics["combined"].BeforeMS != 7 {
		t.Fatal(metrics)
	}
	// Both job ratios use the same sampled rounds, so their product is always 2.
	for _, x := range []float64{g.Speedup, g.CI95[0], g.CI95[1]} {
		if math.Abs(x-math.Sqrt2) > 1e-10 {
			t.Fatalf("unpaired geometric mean: %+v", g)
		}
	}
}

func TestWorkerCounters(t *testing.T) {
	jobs := []job{{Name: "sort"}}
	for _, v := range []result{
		{"native": 0, "interpreted": 0, "jitCompiled": 1, "sort": 1},
		{"native": 1, "interpreted": 0, "jitCompiled": 0, "sort": 1},
		{"native": 1, "interpreted": 0, "jitCompiled": 1, "sort": 0},
		{"native": 1, "interpreted": .5, "jitCompiled": 1, "sort": 1},
		{"native": 1, "interpreted": 0, "jitCompiled": 1, "jitFailed": 1, "sort": 1},
		{"native": 1, "interpreted": 0, "jitCompiled": 1},
		{"native": 1, "jitCompiled": 1, "sort": 1},
		{"jitCompiled": 1, "jitFailed": 0, "sort": 1},
	} {
		if v.validate(jobs, false) == nil {
			t.Fatalf("accepted invalid worker output: %+v", v)
		}
	}
}

func TestNativeCounters(t *testing.T) {
	jobs := []job{{Name: "sort"}}
	native := result{"nativeLinux": 1, "sort": 0.5}
	if native.validate(jobs, true) != nil || native.validate(jobs, false) == nil {
		t.Fatal("native protocol confused with JIT")
	}
	delete(native, "nativeLinux")
	if native.validate(jobs, true) == nil {
		t.Fatal("missing native marker")
	}
	if _, err := (options{native: true, baseline: "other", pairs: 1}).run(t.Context(), t.TempDir()); err == nil {
		t.Fatal("ambiguous baseline")
	}
}
