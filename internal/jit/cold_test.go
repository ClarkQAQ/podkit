package jit

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestColdInstructions(t *testing.T) {
	rng := rand.New(rand.NewPCG(29, 23))
	ops := []uint32{
		0x91000000, 0x11400000, 0xd1000000, 0x51000000, 0xd2800000, 0x52800000,
		0x90000000, 0xb0000000, 0xd0000000, 0xf0000000, 0x8b000000, 0x4b000000,
		0xeb00001f, 0x6b00001f, 0x7100001f, 0xf100001f, 0xaa0003e0, 0x2a0003e0,
		0xd65f0000, 0xd61f0000, 0xd63f0000, 0x94000000, 0x14000000,
		0x34000000, 0x35000000, 0xb4000000, 0xb5000000, 0x54000000,
	}
	e := newEngine(t)
	s := memory.New(1)
	e.cold = &codePage{offsets: &emptyOffsets, visits: new([pageSize / 4]uint8)}
	for _, base := range ops {
		for i := range 256 {
			op := base | rng.Uint32()&0x1f03ff
			switch base {
			case 0xaa0003e0, 0x2a0003e0:
				op = base | rng.Uint32()&0x1f001f
			case 0xd65f0000, 0xd61f0000, 0xd63f0000:
				op = base | rng.Uint32()&0x3e0
			case 0x54000000:
				op = base | rng.Uint32()&0xffffe0 | uint32(i&15)
			}
			a := arm64.CPU{NZCV: uint64(i>>4) << 28, PC: 0x800004}
			for j := range a.X {
				a.X[j] = rng.Uint64()
			}
			b := a
			e.coldPC = a.PC
			binary.LittleEndian.PutUint32(e.cold.data[4:], op)
			_, _, count, err := e.RunCold(&a, s, 1)
			want := b.Step(op, s)
			if err != want || count != 1 || a != b {
				t.Fatalf("op %08x NZCV %x/%x PC %x/%x err %v/%v", op, a.NZCV, b.NZCV, a.PC, b.PC, err, want)
			}
		}
	}
}

func TestColdCopyOnWrite(t *testing.T) {
	e := newEngine(t)
	e.used, e.threshold = eagerBytes, 10
	m := mappedProgram(t, 0xf9400020)
	if !m.Map(0, pageSize, memory.Read|memory.Write, false) || !m.Put64(0, 11) || !m.Put32(pageSize+4, 0xf9000022) || !m.Put32(pageSize+8, 0xf9400023) {
		t.Fatal("setup")
	}
	for i := range 2 {
		child := m.Fork()
		c := arm64.CPU{PC: pageSize}
		c.X[2] = uint64(i + 21)
		e.Run(&c, m)
		_, _, count, err := e.RunCold(&c, m, 3)
		if err != nil || count != 3 || c.X[0] != child.Uint64(0) || c.X[3] != c.X[2] || m.Uint64(0) != c.X[2] {
			t.Fatal(i, count, c.X, err)
		}
	}
	m.Protect(0, pageSize, memory.Read)
	c := arm64.CPU{PC: pageSize}
	e.Run(&c, m)
	pc, _, n, err := e.RunCold(&c, m, 3)
	if err != arm64.ErrFault || pc != pageSize+4 || n != 2 || c.PC != pc {
		t.Fatal(pc, n, c.PC, err)
	}
}

func TestColdMemory(t *testing.T) {
	e := newEngine(t)
	e.cold = &codePage{offsets: &emptyOffsets, visits: new([pageSize / 4]uint8)}
	got, want := memory.New(1), memory.New(1)
	for _, m := range []*memory.Space{got, want} {
		if !m.Map(0, 2*pageSize, memory.Read|memory.Write, false) || !m.Put64(0, 0) || !m.Put64(pageSize, 0) {
			t.Fatal("map")
		}
	}
	rng := rand.New(rand.NewPCG(42, 11))
	// Single and paired transfers with offset, index, pre/post increment
	// and page crossings. Compare memory as well as register writeback.
	for _, base := range []uint32{0x39000020, 0x38000020, 0x38226820, 0xa8000c20} {
		for range 512 {
			op := base | rng.Uint32()&0x400000
			switch base {
			case 0x39000020:
				op |= rng.Uint32() & 0xc000fc00
			case 0x38000020:
				op |= rng.Uint32() & 0xc01ffc00
			case 0x38226820:
				op |= rng.Uint32() & 0xc0001000
			default:
				op |= rng.Uint32() & 0x01bf8000
			}
			a := arm64.CPU{}
			a.X[0], a.X[1], a.X[2], a.X[3] = rng.Uint64(), pageSize-16+rng.Uint64()%32, rng.Uint64()%16, rng.Uint64()
			b := a
			binary.LittleEndian.PutUint32(e.cold.data[:], op)
			_, _, count, err := e.RunCold(&a, got, 1)
			if expected := b.Step(op, want); err != expected || count != 1 || a.X != b.X || a.PC != b.PC {
				t.Fatalf("op %08x err %v/%v regs %x/%x", op, err, expected, a.X, b.X)
			}
			for _, addr := range []uint64{0, pageSize} {
				if *got.PageAt(addr).Data != *want.PageAt(addr).Data {
					t.Fatalf("op %08x memory at %x", op, addr)
				}
			}
		}
	}
}

func TestColdCodeWrite(t *testing.T) {
	e := newEngine(t)
	e.used, e.threshold = eagerBytes, 4
	m := mappedProgram(t, 0xb9000020) // STR W0, [X1]
	c := arm64.CPU{PC: pageSize}
	c.X[0], c.X[1] = 0xd28000e2, pageSize+4 // MOV X2, #7
	e.Run(&c, m)
	if _, _, n, err := e.RunCold(&c, m, 2); err != nil || n != 1 || c.PC != pageSize+4 {
		t.Fatalf("did not stop after code write, steps=%d err=%v", n, err)
	}
	e.Invalidate()
	e.Run(&c, m)
	if _, _, n, err := e.RunCold(&c, m, 1); err != nil || n != 1 || c.X[2] != 7 {
		t.Fatalf("stale code, steps=%d err=%v x2=%d", n, err, c.X[2])
	}
}
