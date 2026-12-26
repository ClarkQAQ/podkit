package jit

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

type testMemory struct {
	code []uint32
	data [2 * pageSize]byte
}

func (m *testMemory) Fetch(addr uint64) (uint32, bool) {
	if addr&3 != 0 || addr/4 >= uint64(len(m.code)) {
		return 0, false
	}
	return m.code[addr/4], true
}
func (m *testMemory) Pointer(addr, size uint64, write bool) uintptr {
	if addr >= uint64(len(m.data)) || size > uint64(len(m.data))-addr {
		return 0
	}
	return uintptr(unsafe.Pointer(&m.data[addr]))
}
func (m *testMemory) Read(addr uint64, dst []byte) bool {
	return addr <= uint64(len(m.data)) && copy(dst, m.data[addr:]) == len(dst)
}
func (m *testMemory) Write(addr uint64, src []byte) bool {
	return addr <= uint64(len(m.data)) && copy(m.data[addr:], src) == len(src)
}

func newEngine(t testing.TB) *Engine {
	t.Helper()
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func TestBranch(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xd2800140, 0x91000c21, 0xf1000400, 0x54ffffc1, 0xd4000001}}
	var c arm64.CPU
	if got := e.Run(&c, m); got != 31 || c.X[1] != 30 || c.PC != 16 || c.NZCV != 0x60000000 {
		t.Fatalf("steps=%d x1=%d pc=%d nzcv=%x", got, c.X[1], c.PC, c.NZCV)
	}
	m.code[0] = 0xd2800040
	e.Invalidate()
	c = arm64.CPU{}
	if got := e.Run(&c, m); got != 7 || c.X[1] != 6 {
		t.Fatalf("after invalidation: steps=%d x1=%d", got, c.X[1])
	}
}

func TestBound(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0x14000000}}
	var c arm64.CPU
	if got := e.Run(&c, m); got < 1 || got > maxRun || c.PC != 0 {
		t.Fatalf("steps=%d pc=%d", got, c.PC)
	}
	e.Close()
	if got := e.Run(&c, m); got != 0 {
		t.Fatal(got)
	}
}

func TestInterpreterFallback(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xd4000001}}
	var c arm64.CPU
	if got := e.Run(&c, m); got != 0 || c.PC != 0 {
		t.Fatal(got, c.PC)
	}
}

func TestNativePrefixFallback(t *testing.T) {
	e := newEngine(t)
	for _, op := range []uint32{0xd4000001, 0xf9400020} { // SVC or cross-page LDR
		m := &testMemory{code: []uint32{0x91000400, op}}
		var c arm64.CPU
		c.X[1] = pageSize - 4
		e.Invalidate()
		if n, fallback := e.RunUntilFallback(&c, m, 10); n != 1 || !fallback || c.PC != 4 || c.X[0] != 1 {
			t.Fatalf("%08x: instructions=%d fallback=%v pc=%x x0=%d", op, n, fallback, c.PC, c.X[0])
		}
		c.PC = 0
		if n, fallback := e.RunUntilFallback(&c, m, 1); n != 1 || fallback || c.PC != 4 || c.X[0] != 2 {
			t.Fatalf("%08x: crossed budget after %d instructions, fallback=%v", op, n, fallback)
		}
	}
}

func TestLoadHintAcrossAddressSpaces(t *testing.T) {
	const load, store, data = pageSize, pageSize + 8, 2 * pageSize
	e := newEngine(t)
	e.table.blocks = 1 << 20
	for i := range 2 {
		s := mappedProgram(t, 0xf9400022) // LDR X2,[X1]
		defer s.Release()
		if !s.Put32(store, 0xf9000022) || !s.Put32(store+4, 0xd4000001) ||
			!s.Map(data, pageSize, memory.Read|memory.Write, false) || !s.Put64(data, 11) {
			t.Fatal("map STR X2,[X1] and data")
		}
		child := s.Fork()
		defer child.Release()
		// Each new image reaches the same version on its first COW write.
		// Clear the previous version together with its cached pointers.
		e.Invalidate()
		if i == 0 {
			e.resolvePage(load, s).visits = new([pageSize / 4]uint8)
		}
		for _, op := range []struct{ pc, initial, want uint64 }{
			{load, 0, 11}, {store, 77, 77}, {load, 0, 77},
		} {
			c := arm64.CPU{PC: op.pc}
			c.X[1], c.X[2] = data, op.initial
			if n := e.Run(&c, s); n != 1 || c.X[2] != op.want || child.Uint64(data) != 11 {
				t.Fatalf("space=%d version=%d pc=%x n=%d x2=%d child=%d", i, s.Version, op.pc, n, c.X[2], child.Uint64(data))
			}
		}
	}
}

func TestMemory(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xf9400020, 0x91000400, 0xf9000420}}
	binary.LittleEndian.PutUint64(m.data[64:], 99)
	var c arm64.CPU
	c.X[1] = 64
	if got := e.Run(&c, m); got != 3 || binary.LittleEndian.Uint64(m.data[72:]) != 100 {
		t.Fatalf("steps=%d x0=%d", got, c.X[0])
	}
}

func compare(t *testing.T, e *Engine, m *testMemory, initial arm64.CPU) {
	t.Helper()
	want, other := initial, *m
	n := 0
	for n < maxInstructions {
		op, ok := other.Fetch(want.PC)
		if !ok {
			break
		}
		if err := want.Step(op, &other); err != nil {
			t.Fatalf("op %08x: %v", op, err)
		}
		n++
	}
	got := initial
	e.Invalidate()
	if actual := e.Run(&got, m); actual != n || want.X != got.X || want.PC != got.PC || want.NZCV != got.NZCV || want.V != got.V || m.data != other.data {
		t.Fatalf("ops=%08x steps=%d/%d PC=%x/%x flags=%x/%x regs=%x/%x", m.code, actual, n, got.PC, want.PC, got.NZCV, want.NZCV, got.X, want.X)
	}
}

func TestArithmetic(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	rng := rand.New(rand.NewPCG(42, 421))
	ops := []uint32{
		0x91000000, 0x31009400, 0x71003000, 0xd1003400, 0xf101f400, 0x8b000000, 0x6b000400, 0xeb000000,
		0xaa000000, 0x8a200000, 0x2a000c00, 0x4a000800, 0xea000000, 0x92401c00, 0x12001c00, 0xf2401c00,
		0xd2800000, 0x92800000, 0xf2c20000, 0x72800400, 0x52800200, 0x12800600, 0xd340fc00, 0xd37df000,
		0x93407c00, 0x93401c00, 0x93441000, 0x33001c00, 0xb3451c00, 0x9b000000, 0x1b008000, 0x9b007c00,
		0x9a800000, 0x1a800400, 0x10001000, 0xb0003000,
	}
	for i := 0; i < 150; i++ {
		c := arm64.CPU{NZCV: rng.Uint64() & 0xf0000000}
		for j := range c.X {
			c.X[j] = rng.Uint64()
		}
		m.code = m.code[:0]
		for range 20 {
			op := ops[rng.IntN(len(ops))] | rng.Uint32()&1023
			if op>>25&15 == 5 || op>>25&15 == 13 {
				op |= rng.Uint32() & 0x1f0000
			}
			if op&0x3fe00800 == 0x1a800000 {
				op |= rng.Uint32() & 0xf000
			}
			m.code = append(m.code, op)
		}
		compare(t, e, m, c)
	}
}

func TestAccess(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	for i := range m.data {
		m.data[i] = byte(i*107 + 5)
	}
	var c arm64.CPU
	c.X[0] = 0x1122334455667788
	c.X[1] = 0x1340
	c.X[2] = 3
	c.X[31] = 0x1820
	for i := range c.V[0] {
		c.V[0][i] = byte(i * 3)
	}
	for _, op := range []uint32{
		0xf9400020, 0xb9400020, 0xb9800020, 0x39400020, 0x39800020, 0x39c00020, 0x79400020, 0x79800020,
		0xf9000420, 0xb9000420, 0x39000420, 0x79000420, 0x3dc00020, 0x3d800420, 0xfd400020, 0xfd000420,
		0xa9bf07e0, 0xa8c107e0, 0x29400820, 0x69400820, 0xad400820, 0xad000820, 0xf8418420, 0x38001c20,
		0xf8627820, 0xb8625820, 0x38626820, 0x3862c820,
	} {
		m.code = []uint32{op}
		compare(t, e, m, c)
	}
}

func TestPageBoundary(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0x91000400, 0xf9000020}}
	var c arm64.CPU
	c.X[1] = pageSize - 7
	if n := e.Run(&c, m); n != 1 || c.PC != 4 || c.X[0] != 1 || m.data[pageSize-7] != 0 {
		t.Fatalf("n=%d pc=%d x0=%d", n, c.PC, c.X[0])
	}
	c.X[1] = 3 * pageSize
	if n := e.Run(&c, m); n != 0 || c.PC != 4 {
		t.Fatal(n, c.PC)
	}
}

func BenchmarkLoop(b *testing.B) {
	m := &testMemory{code: []uint32{0xf9400020, 0x91000400, 0xf9000020, 0xf1000442, 0x54ffff81}}
	for _, name := range []string{"native", "interpreter", "cold"} {
		b.Run(name, func(b *testing.B) {
			e := newEngine(b)
			var c arm64.CPU
			for b.Loop() {
				c.PC = 0
				c.X[2] = 100
				if name == "interpreter" {
					for c.PC < 20 {
						op, _ := m.Fetch(c.PC)
						if err := c.Step(op, m); err != nil {
							b.Fatal(err)
						}
					}
					continue
				}
				if name == "cold" {
					e.Invalidate()
				}
				for c.PC < 20 {
					if e.Run(&c, m) == 0 {
						b.Fatal(c.PC)
					}
				}
			}
		})
	}
}

type highMemory struct{ testMemory }

func (m *highMemory) Fetch(pc uint64) (uint32, bool) {
	return m.testMemory.Fetch(pc - 0x7f000578c0)
}

func TestHighAddressADR(t *testing.T) {
	e := newEngine(t)
	m := new(highMemory)
	m.code = []uint32{0x10000061}
	c := arm64.CPU{PC: 0x7f000578c0}
	if n := e.Run(&c, m); n != 1 || c.X[1] != 0x7f000578cc {
		t.Fatalf("n=%d x1=%x", n, c.X[1])
	}
}

func TestConditions(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	for cc := uint32(0); cc < 16; cc++ {
		m.code = []uint32{0x54000040 | cc}
		e.Invalidate()
		for flags := uint64(0); flags < 16; flags++ {
			got := arm64.CPU{NZCV: flags << 28}
			want := got
			if err := want.Step(m.code[0], m); err != nil {
				t.Fatal(err)
			}
			if n := e.Run(&got, m); n != 1 || got.PC != want.PC || got.NZCV != want.NZCV {
				t.Fatalf("cc=%d flags=%x n=%d pc=%x/%x", cc, flags, n, got.PC, want.PC)
			}
		}
	}
}

func TestMemoryInvalidation(t *testing.T) {
	e := newEngine(t)
	s := memory.New(1)
	s.Map(pageSize, pageSize, memory.Read|memory.Write|memory.Exec, false)
	s.Put32(pageSize, 0xf9400020)
	s.Map(0, pageSize, memory.Read|memory.Write, false)
	s.Put64(0, 123)
	c := arm64.CPU{PC: pageSize}
	if n := e.Run(&c, s); n != 1 || c.X[0] != 123 {
		t.Fatal(n, c.X[0])
	}
	s.Map(0, pageSize, memory.Read|memory.Write, false)
	s.Put64(0, 456)
	e.InvalidateMemory()
	c.PC = pageSize
	if n := e.Run(&c, s); n != 1 || c.X[0] != 456 {
		t.Fatal(n, c.X[0])
	}
	if runs, compiled, _ := e.Stats(); runs != 2 || compiled != 1 {
		t.Fatal(runs, compiled)
	}
	s.Protect(0, pageSize, memory.Write)
	e.InvalidateMemory()
	c.PC = pageSize
	if n := e.Run(&c, s); n != 0 || c.PC != pageSize {
		t.Fatal(n, c.PC)
	}
	s.Put32(pageSize, 0xd2800140)
	e.Invalidate()
	if n := e.Run(&c, s); n != 1 || c.X[0] != 10 {
		t.Fatal(n, c.X[0])
	}
}

func TestArenaRollover(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xd2800140, 0xd4000001, 0xd2800180}}
	var c arm64.CPU
	if n := e.Run(&c, m); n != 1 || c.X[0] != 10 {
		t.Fatal(n, c.X[0])
	}
	e.used = len(e.arena)
	c.PC = 8
	if n := e.Run(&c, m); n != 1 || c.X[0] != 12 {
		t.Fatal(n, c.X[0])
	}
	c.PC = 0
	if n := e.Run(&c, m); n != 1 || c.X[0] != 10 {
		t.Fatal(n, c.X[0])
	}
}

func TestMemoryAfterFlags(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xf100045f, 0xf9400020, 0xb9001022, 0xa9410c20, 0xa9be0fe0}}
	c := arm64.CPU{}
	c.X[1], c.X[2], c.X[31] = 4096+128, 5, 4096+256
	compare(t, e, m, c)
}

func TestZeroCacheLine(t *testing.T) {
	e := newEngine(t)
	for _, addr := range []uint64{0, 63, 64, pageSize - 1, pageSize, pageSize*2 - 1} {
		m := &testMemory{code: []uint32{0xd50b7423, 0xf9400024, 0xd50b743f}}
		for i := range m.data {
			m.data[i] = 0xff
		}
		var c arm64.CPU
		c.X[1], c.X[3], c.X[31] = addr&^63, addr, pageSize+128
		compare(t, e, m, c)
	}
	e.Invalidate()
	m := &testMemory{code: []uint32{0x91000400, 0xd50b7423}}
	var c arm64.CPU
	c.X[3] = 2 * pageSize
	if n := e.Run(&c, m); n != 1 || c.PC != 4 || c.X[0] != 1 {
		t.Fatal(n, c.PC, c.X[0])
	}
}
