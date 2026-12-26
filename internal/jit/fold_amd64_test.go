package jit

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
)

func TestAMD64FoldedArithmetic(t *testing.T) {
	e := newEngine(t)
	rng := rand.New(rand.NewPCG(915, 427))
	accelerated := 0
	for range 250 {
		m := new(amd64Program)
		m.code = []uint32{
			0x9ba17c02, // UMULL X2,W0,W1
			0x9b227c03, // SMULL X3,W0,W2
			0x8b558064, // ADD X4,X3,X21,LSR #32
		}
		// Keep the seed products live while varying internal dependencies.
		for j := 0; j < 32; j++ {
			d := uint32(5 + rng.IntN(14))
			n := uint32(2 + rng.IntN(3))
			r := uint32(2 + rng.IntN(3))
			op := []uint32{0x9ba07c00, 0x9b207c00, 0x8b000000, 0xab000000, 0xeb000000,
				0xca000000, 0x9a800000, 0xfa400000, 0x9b000000, 0x8b400c00}[rng.IntN(10)]
			switch op {
			case 0x9a800000:
				op |= rng.Uint32() & 0x4000f400
			case 0xfa400000:
				op |= rng.Uint32() & 0xf800
				d &= 15
			case 0x9b000000:
				op |= 2 << 10
			}
			m.code = append(m.code, op|r<<16|n<<5|d)
		}
		// Use a folded value in a dynamic operation, then test the live-out NZCV.
		m.code = append(m.code, 0x8b020000, 0x9a810007)
		for i, op := range m.code {
			binary.LittleEndian.PutUint32(m.page[4*i:], op)
		}
		probe := compiler{page: &codePage{offsets: &emptyOffsets, data: m.page}}
		if probe.fold() {
			accelerated++
		}
		e.Invalidate()
		for mode := range 3 {
			got := arm64.CPU{NZCV: rng.Uint64() & 0xf0000000}
			for i := range got.X {
				got.X[i] = rng.Uint64()
			}
			got.X[0] &= 0xffffffff00000000
			got.X[1] &= 0xffffffff00000000
			got.X[21] = 0
			switch mode {
			case 1:
				got.X[0] |= 1
				got.X[1] |= 7
			case 2:
				got.X[21] = 1 << 40
			}
			want := got
			for _, op := range m.code {
				if err := want.Step(op, m); err != nil {
					t.Fatalf("%08x: %v", op, err)
				}
			}
			if n := e.Run(&got, m); n != len(m.code) || got.X != want.X || got.NZCV != want.NZCV || got.PC != want.PC {
				t.Fatalf("mode=%d n=%d regs=%x/%x flags=%x/%x ops=%08x", mode, n, got.X, want.X, got.NZCV, want.NZCV, m.code)
			}
		}
	}
	if accelerated < 200 {
		t.Fatalf("specialized only %d sequences", accelerated)
	}
}

func TestAMD64Trace(t *testing.T) {
	e := newEngine(t)
	m := new(amd64Program)
	// CMP X0,#3; B.EQ taken; MOV X1,#2; B end; taken: MOV X1,#1; end: ADD X1,#1.
	m.code = []uint32{0xf1000c1f, 0x54000060, 0xd2800041, 0x14000002, 0xd2800021, 0x91000421}
	for i, op := range m.code {
		binary.LittleEndian.PutUint32(m.page[4*i:], op)
	}
	page := &codePage{offsets: &emptyOffsets, data: m.page, visits: new([pageSize / 4]uint8)}
	page.visits[0], page.visits[4] = 10, 10
	e.dispatch.pages[0] = page
	if entry := e.lookup(0, m); entry == 0 || len(page.links[4]) != 0 {
		t.Fatal("did not inline the hot target")
	}
	for _, v := range []uint64{3, 0, 4, 3} {
		got := arm64.CPU{}
		got.X[0] = v
		want := got
		n := 0
		for want.PC < uint64(4*len(m.code)) {
			if err := want.Step(m.code[want.PC/4], m); err != nil {
				t.Fatal(err)
			}
			n++
		}
		if e.Run(&got, m) != n || got.PC != want.PC || got.X != want.X || got.NZCV != want.NZCV {
			t.Fatalf("x0=%d pc=%x flags=%x x1=%d", v, got.PC, got.NZCV, got.X[1])
		}
	}
}
