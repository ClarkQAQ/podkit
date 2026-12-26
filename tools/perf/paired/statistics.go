package main

import (
	"math"
	"math/rand/v2"
	"slices"
)

const bootstrapSamples = 10000

type pair struct {
	before, after result
}

type metric struct {
	BeforeMS float64    `json:"beforeMS,omitempty"`
	AfterMS  float64    `json:"afterMS"`
	AfterCI  [2]float64 `json:"afterMSCI95"`
	Speedup  float64    `json:"speedup,omitempty"`
	CI95     [2]float64 `json:"ci95,omitzero"`
}

type geomean struct {
	Speedup float64    `json:"geomean"`
	CI95    [2]float64 `json:"ci95"`
}

func median(xs []float64) float64 {
	slices.Sort(xs)
	return (xs[(len(xs)-1)/2] + xs[len(xs)/2]) / 2
}

func interval(xs []float64) [2]float64 {
	slices.Sort(xs)
	return [2]float64{xs[249], xs[9749]}
}

// Resample whole rounds. All workload ratios in a geometric mean use
// the same bootstrap indices, including both observations of each pair.
func summarize(pairs []pair, jobs []job) (map[string]metric, *geomean) {
	keys := []string{"cold.boot", "warm.boot", "combined"}
	for _, j := range jobs {
		keys = append(keys, "warm."+j.Name)
	}
	live := pairs[0].before != nil
	var mean *geomean
	if live {
		mean = new(geomean)
	}
	type estimates struct {
		point     metric
		ms, speed []float64
	}
	series := make([]estimates, len(keys))
	means := make([]float64, 0, bootstrapSamples)
	rng := rand.New(rand.NewPCG(19, 61))
	a, b := make([]float64, len(pairs)), make([]float64, len(pairs))
	draw := slices.Clone(pairs)
	for i := 0; i <= bootstrapSamples; i++ {
		if i > 0 {
			for j := range draw {
				draw[j] = pairs[rng.IntN(len(pairs))]
			}
		}
		logsum := 0.0
		for pos, key := range keys {
			for j, p := range draw {
				a[j], b[j] = p.before[key], p.after[key]
			}
			m := metric{AfterMS: median(b)}
			if live {
				m.BeforeMS = median(a)
				m.Speedup = m.BeforeMS / m.AfterMS
				if pos >= 3 {
					logsum += math.Log(m.Speedup)
				}
			}
			s := &series[pos]
			if i == 0 {
				s.point = m
			} else {
				s.ms = append(s.ms, m.AfterMS)
				if live {
					s.speed = append(s.speed, m.Speedup)
				}
			}
		}
		if live {
			x := math.Exp(logsum / float64(len(jobs)))
			if i == 0 {
				mean.Speedup = x
			} else {
				means = append(means, x)
			}
		}
	}
	out := make(map[string]metric, len(keys))
	for pos, key := range keys {
		s := series[pos]
		s.point.AfterCI = interval(s.ms)
		if live {
			s.point.CI95 = interval(s.speed)
		}
		out[key] = s.point
	}
	if live {
		mean.CI95 = interval(means)
	}
	return out, mean
}
