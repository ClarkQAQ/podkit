package main

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestAutomaticCPUs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	r := report{Guest: "arm64", Threads: 2, Iterations: 5000, Pairs: make([]pair, 1)}
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !r.Auto || r.CPUs != runtime.GOMAXPROCS(0) || r.Threads != 2 || r.TotalIterations != 10000 || r.Checksum != checksum(2, 5000) {
		t.Fatalf("wrong CPU quota or workload: %+v", r)
	}
}

func TestGuestThreads(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			r := report{Guest: arch, CPUs: 2, Threads: 3, Iterations: 20000, Pairs: make([]pair, 1)}
			if err := r.run(ctx); err != nil {
				t.Fatal(err)
			}
			for _, sample := range []sample{r.Pairs[0].Single, r.Pairs[0].Multi} {
				if sample.WallMS <= 0 || sample.Native+sample.Interpreted < uint64(r.Threads*r.Iterations)*5 {
					t.Fatalf("invalid execution counts: %+v", sample)
				}
			}
		})
	}
}
