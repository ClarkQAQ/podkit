package arm64

import (
	"math"
	"testing"
)

type testMemory [128]byte

func (m *testMemory) Read(addr uint64, b []byte) bool {
	return addr <= uint64(len(m)) && copy(b, m[addr:]) == len(b)
}
func (m *testMemory) Write(addr uint64, b []byte) bool {
	return addr <= uint64(len(m)) && copy(m[addr:], b) == len(b)
}

func steps(t *testing.T, c *CPU, m Memory, ops ...uint32) {
	t.Helper()
	for _, op := range ops {
		if err := c.Step(op, m); err != nil {
			t.Fatalf("pc %#x op %08x: %v", c.PC, op, err)
		}
	}
}

func TestCarryAndConditions(t *testing.T) {
	var c CPU
	steps(t, &c, nil, 0x92800000, 0xb1000401, 0x9a1f03e2)
	if c.X[1] != 0 || c.X[2] != 1 || c.NZCV != zero|carry {
		t.Fatalf("add carry: %+v", c)
	}
	steps(t, &c, nil, 0xf1000423, 0x1a9f27e4)
	if c.X[3] != math.MaxUint64 || c.X[4] != 1 || c.NZCV != negative {
		t.Fatalf("sub: %+v", c)
	}
	steps(t, &c, nil, 0x12b00005, 0x310004a6)
	if c.X[6] != 1<<31 || c.NZCV != negative|overflow {
		t.Fatalf("W overflow: %+v", c)
	}
	steps(t, &c, nil, 0x7a4660a0)
	if c.NZCV != negative|overflow || !c.cond(12) || c.cond(13) {
		t.Fatalf("ccmp: %08x", c.NZCV)
	}
}

func TestVectorShiftLong(t *testing.T) {
	var c CPU
	c.V[0] = [16]byte{8: 1, 9: 2, 15: 0xff}
	c.V[4] = [16]byte{1, 2, 3, 4, 5, 6, 7, 8}
	steps(t, &c, nil, 0x6e213802, 0x2ea13884)
	if c.V[2] != [16]byte{1: 1, 3: 2, 15: 0xff} || c.V[4] != [16]byte{4: 1, 2, 3, 4, 12: 5, 6, 7, 8} {
		t.Fatalf("shll2 %x, shll %x", c.V[2], c.V[4])
	}
	if c.Step(0x5f08a400, nil) != ErrIllegal {
		t.Fatal("scalar sshll")
	}
}

func TestVectorRound(t *testing.T) {
	for _, tc := range []struct {
		op   uint32
		want [4]float32
	}{
		{0x4e218800, [4]float32{-2, -2, 2, 2}},
		{0x4ea18800, [4]float32{-2, -1, 2, 3}},
		{0x4e219800, [4]float32{-3, -2, 1, 2}},
		{0x4ea19800, [4]float32{-2, -1, 1, 2}},
		{0x6e218800, [4]float32{-3, -2, 2, 3}},
		{0x6e219800, [4]float32{-3, -2, 1, 2}},
		{0x6ea19800, [4]float32{-3, -2, 1, 2}},
	} {
		c := CPU{FPCR: 2 << 22}
		for i, x := range []float32{-2.5, -1.5, 1.5, 2.5} {
			set(lane(&c.V[0], i*4, 4), uint64(math.Float32bits(x)))
		}
		steps(t, &c, nil, tc.op)
		for i, want := range tc.want {
			if got := fpValue(get(lane(&c.V[0], i*4, 4)), 4); got != float64(want) {
				t.Fatalf("op %08x lane %d: %g, want %g", tc.op, i, got, want)
			}
		}
		if (c.FPSR&16 != 0) != (tc.op == 0x6e219800) {
			t.Fatalf("op %08x FPSR %x", tc.op, c.FPSR)
		}
	}
}

func TestVectorFloatWidth(t *testing.T) {
	var c CPU
	c.V[2][0] = 123
	set(c.V[3][:8], math.Float64bits(1.25))
	set(c.V[3][8:], math.Float64bits(-4.5))
	steps(t, &c, nil, 0x4e616862, 0x4e617843)
	if c.V[2][0] != 123 || get(c.V[3][:8]) != math.Float64bits(1.25) || get(c.V[3][8:]) != math.Float64bits(-4.5) {
		t.Fatalf("upper half: %x %x", c.V[2], c.V[3])
	}
	steps(t, &c, nil, 0x0e616862, 0x0e617843)
	if get(c.V[2][8:]) != 0 || get(c.V[3][:8]) != math.Float64bits(1.25) || get(c.V[3][8:]) != math.Float64bits(-4.5) {
		t.Fatalf("lower half: %x %x", c.V[2], c.V[3])
	}
}

func TestBitfieldsAndBranches(t *testing.T) {
	c := CPU{PC: 0x7f000578c0}
	steps(t, &c, nil, 0x10000061) // adr x1, .+12
	if c.X[1] != 0x7f000578cc {
		t.Fatal("ADR truncated high address")
	}
	steps(t, &c, nil, 0x92800000, 0x9201f002, 0x934c3c03, 0xb3781c02)
	if c.X[2] != 0xaaaaaaaaaaaaffaa || c.X[3] != math.MaxUint64 {
		t.Fatalf("bitfield %x", c.X)
	}
	c.X[0], c.X[1] = 1, 0x7000
	steps(t, &c, nil, 0x93c13002)
	if c.X[2] != 1<<52|7 {
		t.Fatalf("extr %x", c.X[2])
	}
	pc := c.PC
	steps(t, &c, nil, 0x94000003, 0xd65f03c0)
	if c.PC != pc+4 || c.X[30] != pc+4 {
		t.Fatal("bl/ret")
	}
	if c.Step(0xd4000001, nil) != ErrSyscall || c.PC != pc+8 {
		t.Fatal("svc")
	}
	if c.Step(0, nil) != ErrIllegal || c.PC != pc+8 {
		t.Fatal("undefined")
	}
}

func TestMemoryWriteback(t *testing.T) {
	var c CPU
	var m testMemory
	c.X[31], c.X[0] = 64, 0x123480
	steps(t, &c, &m, 0xf81f0fe0, 0x388107e1, 0xa9bf07e0, 0xa8c10fe2)
	if c.X[1] != math.MaxUint64-127 || c.X[2] != c.X[0] || c.X[3] != c.X[1] || c.X[31] != 64 {
		t.Fatalf("stack: %x", c.X)
	}
	c.X[31] = 128
	if c.Step(0xa8c10fe2, &m) != ErrFault || c.X[31] != 128 || c.PC != 16 {
		t.Fatal("fault writeback")
	}
}

func TestExclusiveAndAtomic(t *testing.T) {
	var c CPU
	var m testMemory
	c.X[2] = 9
	steps(t, &c, &m, 0xc85ffc01)
	m[0] = 3
	steps(t, &c, &m, 0xc803fc02)
	if m[0] != 3 || c.X[3] != 1 {
		t.Fatal("lost reservation")
	}
	steps(t, &c, &m, 0xc85ffc01, 0xc803fc02)
	if m[0] != 9 || c.X[3] != 0 {
		t.Fatal("exclusive store")
	}
	c.X[1], c.X[2] = 9, 11
	steps(t, &c, &m, 0xc8e1fc02, 0xf8e20003)
	if c.X[1] != 9 || c.X[3] != 11 || m[0] != 22 {
		t.Fatal("CAS and ADD")
	}
}

func TestFPAndNEON(t *testing.T) {
	var c CPU
	steps(t, &c, nil, 0x1e6f1000, 0x1e621001, 0x1f410402, 0x1e780042, 0x9e660044, 0x1e602030, 0x1e60cc23)
	if c.X[2] != 10 || c.X[4] != math.Float64bits(10) || c.NZCV != carry || c.V[3] != c.V[1] {
		t.Fatalf("float %+v", c)
	}
	var m testMemory
	for i := range m {
		m[i] = byte(i)
	}
	steps(t, &c, &m, 0x4cdfa020, 0x4c008020, 0x4c408020)
	if c.X[1] != 32 || c.V[0][15] != 15 || c.V[1][0] != 16 || m[33] != 16 || m[34] != 1 {
		t.Fatal("LD1, ST2, LD2")
	}
	steps(t, &c, &m, 0x4e205820, 0x4e31b800)
	if c.V[0] != [16]byte{48} {
		t.Fatalf("cnt / addv: %v", c.V[0])
	}
}

func FuzzStep(f *testing.F) {
	for _, op := range []uint32{0, 0xffffffff, 0x4c408020, 0xd4000001, 0x7ea1b820, 0xc85ffc01} {
		f.Add(op)
	}
	f.Fuzz(func(t *testing.T, op uint32) {
		var c CPU
		var m testMemory
		e := c.Step(op, &m)
		if e != nil && e != ErrSyscall && c.PC != 0 {
			t.Fatal("faulting instruction advanced PC")
		}
	})
}

func TestFloatingDifferenceAndPairs(t *testing.T) {
	var c CPU
	set(c.V[29][:8], math.Float64bits(-7))
	set(c.V[30][:8], math.Float64bits(2))
	steps(t, &c, nil, 0x7efed7bd) // FABD D29, D29, D30
	if get(c.V[29][:8]) != math.Float64bits(9) {
		t.Fatal("scalar FABD")
	}
	for i := 0; i < 4; i++ {
		set(lane(&c.V[2], 4*i, 4), fpBits(float64(i), 4))
		set(lane(&c.V[3], 4*i, 4), fpBits(2, 4))
	}
	steps(t, &c, nil, 0x6ea3d441)
	for i, want := range []float64{2, 1, 0, 1} {
		if get(lane(&c.V[1], i*4, 4)) != fpBits(want, 4) {
			t.Fatal("vector FABD")
		}
	}
	for i, x := range []float64{1, 5, -3, 2} {
		set(lane(&c.V[1+i/2], i%2*8, 8), math.Float64bits(x))
	}
	steps(t, &c, nil, 0x6e62d423, 0x6ee2f464)
	if get(c.V[3][:8]) != math.Float64bits(6) || get(c.V[4][:8]) != math.Float64bits(-1) || get(c.V[4][8:]) != math.Float64bits(-3) {
		t.Fatal("FADDP / FMINP")
	}
}

func TestStoreUpperDoubleword(t *testing.T) {
	var m testMemory
	var c CPU
	c.X[12] = 24
	copy(c.V[2][8:], []byte("upper-64"))
	steps(t, &c, &m, 0x4d008582)
	if string(m[24:32]) != "upper-64" {
		t.Fatal(m[24:32])
	}
}

func TestLinuxFeatureRegisters(t *testing.T) {
	c := new(CPU)
	for _, test := range []struct {
		op   uint32
		want uint64
	}{
		{0xd5380000, 0xf0000}, {0xd53800a0, 1 << 31}, {0xd53800c0, 0},
		{0xd5380400, 0x11}, {0xd5380480, 0}, {0xd5380600, 0}, {0xd5380620, 0},
	} {
		c.X[3] = ^uint64(0)
		pc := c.PC
		if err := c.Step(test.op|3, new(testMemory)); err != nil || c.X[3] != test.want || c.PC != pc+4 {
			t.Fatalf("MRS %#x returned %#x, %v", test.op, c.X[3], err)
		}
	}
	if err := c.Step(0xd5381000, new(testMemory)); err != ErrIllegal {
		t.Fatalf("privileged register read: %v", err)
	}
}
