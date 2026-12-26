package jitx86

import (
	"encoding/hex"
	"math/rand/v2"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestMixedTraceRetirement(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 660))
	// The generated programs can skip whole instructions, never leave
	// the mapped data page and always balance the guest stack.
	choices := []string{
		"4801d8", "4c01e8", "4d01ec", "4531ec", "4d89e5", "4189c5", "4c89e3", "01d1", "4809ca", "4885c0", "4531ed",
		"4883c103", "4183fd00", "4d85e4", "88dc", "4c0f44e0", "4d01e5", "488b07", "448b6f04", "448b670c", "4c896f10",
		"48895708", "48894718", "4c8927", "4c016718", "48014f08", "48837f1000", "f00fb10f", "f00947fc", "483b4710", "8b4ffc",
		"4d29ec", "4829c0", "4885c174034801ca4839c1", "4839cb76034189cd4531e4", "4d39ec7e034c89e94885c0",
		"415489c341554531ed4156415e415d415c", "4c8b67404c8b6f28448b5730", "41ffc4", "4c0f45e9", "488d4c1301",
		"4839c175074881c333000000", "4983c501", "4d39ec", "6601d8", "664531ed", "31c074034889c1", "4883fa1c7203909090",
	}
	for trial := range 96 {
		checkTraceRetirement(t, rng, trial, choices)
	}
}
func checkTraceRetirement(t *testing.T, rng *rand.Rand, trial int, choices []string) {
	t.Helper()
	a, b := memory.New(1), memory.New(1)
	defer a.Release()
	defer b.Release()
	start := uint64(0x1f80 + rng.IntN(128))
	code := []byte{}
	for range 60 {
		data, err := hex.DecodeString(choices[rng.IntN(len(choices))])
		if err != nil {
			t.Fatal(err)
		}
		code = append(code, data...)
	}
	end := start + uint64(len(code))
	code = append(code, 0xf, 5)
	for _, s := range []*memory.Space{a, b} {
		if !s.Map(0x1000, 8192, 5, false) || !s.Load(start, code) || !s.Map(0x4000, 4096, 3, false) || !s.Put64(0x4000, 0) {
			t.Fatal("map")
		}
	}
	j := new(Engine)
	defer j.Close()
	native := 0
	for pass := range 24 {
		c := x86.CPU{RIP: start, RFLAGS: 0x202 | rng.Uint64()&0xcd5}
		for i := range c.R {
			c.R[i] = rng.Uint64()
		}
		c.R[4], c.R[7] = 0x4ff0, 0x4080
		want := c
		for c.RIP != end {
			if c.RIP < start || c.RIP > end {
				t.Fatalf("trial %d pc escaped %#x", trial, c.RIP)
			}
			j.BeginSpace(a)
			if trial%2 != 0 {
				j.current.run = hintThreshold
			}
			budget := rng.IntN(48) + 1
			n := j.Run(&c, a, budget)
			native += n
			if n > budget {
				t.Fatal("exceeded budget")
			}
			if n == 0 {
				if err := c.Step(a); err != nil {
					t.Fatalf("trial=%d fault +%x %v", trial, c.RIP-start, err)
				}
				n = 1
			}
			pc := want.RIP
			for range n {
				if err := want.Step(b); err != nil {
					t.Fatalf("interpreter trial=%d pc=%x %v", trial, want.RIP, err)
				}
			}
			sameData := *a.PageAt(0x4000).Data == *b.PageAt(0x4000).Data
			if c.R != want.R || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS || !sameData {
				t.Fatalf("trial %d pass %d start %x pc %x n%d rip %x/%x flags=%x/%x data=%v R=%x/%x code=%x", trial, pass, start, pc, n, c.RIP, want.RIP, c.RFLAGS, want.RFLAGS, sameData, c.R, want.R, code)
			}
		}
	}

	if native == 0 {
		t.Fatal("no native instructions")
	}
}
