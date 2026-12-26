package jit

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestRegisterLoop(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ops       []uint32
		optimized bool
	}{
		{"conditional", []uint32{0x8b0a0128, 0x8b080129, 0xf10005ce, 0x54ffffa1}, true},       // ADD, ADD, SUBS, B.NE
		{"register", []uint32{0x9b09290b, 0x51000508, 0x35ffffc8}, true},                      // MADD, SUB W8, CBNZ
		{"bit", []uint32{0x91000508, 0x361fffe8}, true},                                       // ADD, TBZ W8,#3
		{"stack", []uint32{0x910007e8, 0x9100051f, 0xf10005ce, 0x54ffffa1}, true},             // ADD X8,SP,#1; ADD SP,X8,#1
		{"read-modify-write", []uint32{0xb3401d28, 0x9a1f0129, 0xf10005ce, 0x54ffffa1}, true}, // BFM, ADC
		{"pressure", []uint32{0x9b09290b, 0xf10005ce, 0x54ffffc1}, false},                     // five unpinned operands
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := memory.New(1)
			defer m.Release()
			const pc = pageSize - 32
			if !m.Map(0, pageSize, memory.Read|memory.Write|memory.Exec, false) {
				t.Fatal("map code")
			}
			for i, op := range tc.ops {
				if !m.Put32(pc+uint64(4*i), op) {
					t.Fatal("load code")
				}
			}
			end := pc + uint64(4*len(tc.ops))
			if !m.Put32(end, 0xd4000001) {
				t.Fatal("load syscall")
			}
			probe := compiler{start: pc, pc: pc, page: &codePage{pageID: 1, offsets: &emptyOffsets, data: *m.FetchPage(0)}}
			for _, op := range tc.ops[:len(tc.ops)-1] {
				if !probe.emit(op) {
					t.Fatalf("unsupported body op %#x", op)
				}
				probe.pc += 4
				probe.n++
			}
			// An ordinary conditional exit extends the trace to the syscall.
			if !probe.branch(tc.ops[len(tc.ops)-1]) || probe.extend == tc.optimized {
				t.Fatalf("unexpected loop allocation, wanted optimized=%v", tc.optimized)
			}
			e := newEngine(t)
			entry := e.lookup(pc, m)
			if entry == 0 {
				t.Fatal("uncompiled loop")
			}
			e.fast[pc>>2] = cachedBlock{pc + 1, entry}
			for _, count := range []uint64{1, 7, 10000} {
				for _, budget := range []int{1, 17, nativeWindow, nativeWindow + 1, maxRun - maxInstructions} {
					got := arm64.CPU{PC: pc, NZCV: 0x30000000}
					for i := range got.X {
						got.X[i] = uint64(i+1) * 0x0102030405060708
					}
					got.X[8], got.X[14] = count|(1<<45), count
					want := got
					n := 0
					for want.PC != end && n < budget {
						for _, op := range tc.ops {
							if err := want.Step(op, m); err != nil {
								t.Fatal(err)
							}
							n++
						}
					}
					e.table.limit = uint64(budget - 1)
					before := e.table.blocks
					ran := invoke(entry, &got, &e.table)
					if ran != n || got.PC != want.PC || got.NZCV != want.NZCV || got.X != want.X || e.table.blocks-before != uint64(n/len(tc.ops)) {
						t.Fatalf("count=%d budget=%d ran=%d/%d blocks=%d pc=%x/%x flags=%x/%x regs=%x/%x", count, budget, ran, n, e.table.blocks-before, got.PC, want.PC, got.NZCV, want.NZCV, got.X, want.X)
					}
				}
			}
		})
	}
}
