package jitx86

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestRegisterLoop(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	rng := rand.New(rand.NewPCG(4, 17))
	table := tlb{fast: new([32768]fastEntry)}
	for _, body := range []string{
		"4989d849c1e00d4c31c349ffce", // shift, XOR, DEC
		"4989d849c1f83f4d09c149ffc6",
		"4989d849c1e00d4c31c34989d849ffce", // dead shifted copy
		"4989d849c1e00d4c31c34d89c049ffce", // live self-copy
		"4189d841c1e8204531c141ffce",
		"4989d849ffce",                     // preserve CF
		"41c1e02049ffce", "49c1e84049ffc6", // masked zero shift
		"41b9ffffffff4983c602",
		"4983c6014983fe05",
		"4989d849c1e0004d29c04983ee01",
		"4d89c04d89c14d89ca4d89d34d89de4d89f74d39ff", // all unpinned registers
		"4189d841c1f8054421c34539c0",
		"4989d849c1e8274d01c14d39c8",
	} {
		for _, branch := range []string{"74", "75"} {
			src := fmt.Sprintf("%s%s%02x", body, branch, byte(-len(body)/2-2))
			entry, b := nativeBlock(t, &arena, src)
			a := emitter{first: b[0].pc}
			if !a.registerLoop(b) {
				t.Fatalf("unexpected fallback %s", src)
			}
			n := len(b)
			for _, budget := range []int{n, 2*n - 1, 2 * n, 11*n + 3, 16384} {
				for _, carry := range []uint64{0, 1} {
					cpu := x86.CPU{RIP: a.first, RFLAGS: 0x6d6 | carry}
					for j := range cpu.R {
						cpu.R[j] = rng.Uint64()
					}
					cpu.R[14] = 3
					want := cpu
					retired := 0
					for retired+n <= budget && want.RIP == a.first {
						for j := range b {
							if err := want.Execute(&b[j].inst, nil); err != nil {
								t.Fatal(err)
							}
						}
						retired += n
					}
					table.budget = uint64(budget)
					if got := enter(entry, &cpu, &table); got != retired || table.blocks != uint64(retired/n) || cpu != want {
						t.Fatalf("%s budget %d: got %d/%d rip=%x regs=%x flags=%x, want %d/%d rip=%x regs=%x flags=%x", src, budget, got, table.blocks, cpu.RIP, cpu.R, cpu.RFLAGS, retired, retired/n, want.RIP, want.R, want.RFLAGS)
					}
				}
			}
		}
	}
}

func TestRegisterLoopFallback(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, body := range []string{"8b0349ffce", "88d841ffce", "48d3e04839d8", "4801d849ffce", "4889d84831c9"} {
		src := fmt.Sprintf("%s75%02x", body, byte(-len(body)/2-2))
		_, b := nativeBlock(t, &arena, src)
		a := emitter{first: b[0].pc}
		if a.registerLoop(b) {
			t.Fatalf("unexpected register loop %s", src)
		}
	}
}
