package jit

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestAMD64Dispatch(t *testing.T) {
	if unsafe.Offsetof(tlb{}.miss) != 8192 || unsafe.Offsetof(tlb{}.addr) != 8200 ||
		unsafe.Offsetof(tlb{}.blocks) != 8208 || unsafe.Offsetof(tlb{}.fast) != 8216 ||
		unsafe.Offsetof(tlb{}.limit) != 8224 || pcOffset != 256 || flagsOffset != 264 ||
		unsafe.Sizeof(cachedBlock{}) != 16 || unsafe.Sizeof(translation{}) != 32 ||
		unsafe.Offsetof(arm64.CPU{}.FPSR) != uintptr(tlsOffset+16) {
		t.Fatal("native dispatcher layout")
	}
	e := newEngine(t)
	// Two forward/backward links, with an indirect branch into the loop.
	m := &testMemory{code: []uint32{0x14000002, 0xd61f0000, 0x17ffffff}}
	c := arm64.CPU{}
	if n := e.Run(&c, m); n < maxRun-maxInstructions+1 || n > maxRun || e.table.blocks != uint64(n) {
		t.Fatalf("retired %d blocks %d", n, e.table.blocks)
	}
	c.PC = 0
	e.table.limit = 4
	before := e.table.blocks
	if n := invoke(e.fast[0].entry, &c, &e.table); n != 5 || c.PC != 4 || e.table.blocks-before != 5 {
		t.Fatalf("linked blocks retired %d pc %#x blocks %d", n, c.PC, e.table.blocks-before)
	}
}

func TestAMD64DispatchCollision(t *testing.T) {
	const base, target = 0x7f000578c0, 0x7f000578c0 + pageSize
	e := newEngine(t)
	m := new(highMemory)
	m.code = make([]uint32, pageSize/4+1)
	m.code[0], m.code[1], m.code[pageSize/4] = 0x14000400, 0xd61f0000, 0x91000421
	dst := e.lookup(target, m)
	slot := &e.fast[(target>>2^target>>16)&(fastSize-1)]
	e.table.limit = maxRun - maxInstructions
	for _, pc := range []uint64{base, base + 4} {
		entry := e.lookup(pc, m)
		for _, block := range []cachedBlock{{target + 1 + 1<<32, dst}, {target + 1, 0}, {target + 1, dst}} {
			*slot = block
			c := arm64.CPU{PC: pc}
			c.X[0] = target
			want := 1
			if block.key == target+1 && block.entry != 0 {
				want = 2
			}
			if n := invoke(entry, &c, &e.table); n != want || c.PC != target+4*uint64(want-1) || c.X[1] != uint64(want-1) {
				t.Fatalf("pc=%x key=%x steps=%d next=%x x1=%d", pc, block.key, n, c.PC, c.X[1])
			}
		}
	}
}

func TestAMD64PartialRetirement(t *testing.T) {
	// STP X0,X2,[X1],#16 crosses a page. Neither the pair nor writeback commits.
	e := newEngine(t)
	m := &testMemory{code: []uint32{0x91000400, 0x14000001, 0xf1000442, 0xa8810820}}
	entry := e.lookup(0, m)
	e.lookup(8, m)
	e.table.limit = maxRun - maxInstructions
	e.table.update(0, uint64(m.Pointer(0, pageSize, true)), true, m)
	var c arm64.CPU
	c.X[1], c.X[2] = pageSize-8, 1
	if n := invoke(entry, &c, &e.table); n != 3 || c.PC != 12 || c.X[0] != 1 || c.X[1] != pageSize-8 ||
		c.NZCV != 0x60000000 || m.data[pageSize-8] != 0 || e.table.blocks != 2 ||
		e.table.miss != 256+16 || e.table.addr != pageSize-8 {
		t.Fatalf("steps=%d pc=%x x1=%x flags=%x blocks=%d miss=%x addr=%x", n, c.PC, c.X[1], c.NZCV, e.table.blocks, e.table.miss, e.table.addr)
	}
}

type amd64Page struct {
	testMemory
	base        uint64
	read, write bool
}

func (m *amd64Page) Pointer(addr, size uint64, write bool) uintptr {
	if addr != m.base || size != pageSize || (write && !m.write) || (!write && !m.read) {
		return 0
	}
	return uintptr(unsafe.Pointer(&m.data[0]))
}

func TestAMD64PageTags(t *testing.T) {
	e := newEngine(t)
	m := new(amd64Page)
	m.code = []uint32{0xf9400002, 0xd4000001, 0xf9000001} // LDR X2,[X0]; SVC; STR X1,[X0]
	const top = ^uint64(pageSize - 1)
	// All 256 slots are empty. Exercise the entire region where the page
	// bias can wrap the address through zero.
	for i := range uint64(256) {
		var c arm64.CPU
		c.X[0] = top - i*pageSize
		if n := e.Run(&c, m); n != 0 || c.PC != 0 {
			t.Fatalf("empty slot for %#x retired %d", c.X[0], n)
		}
	}
	for _, base := range []uint64{0, 1 << 49, top, top - 255*pageSize} {
		for mode := range 4 {
			m.base, m.read, m.write = base, mode&1 != 0, mode&2 != 0
			e.InvalidateMemory()
			last := m.data[pageSize-8 : pageSize]
			binary.LittleEndian.PutUint64(last, 7)
			c := arm64.CPU{PC: 8}
			c.X[0], c.X[1] = base+pageSize-8, 11
			if n := e.Run(&c, m); (n == 1) != m.write || (binary.LittleEndian.Uint64(last) == 11) != m.write {
				t.Fatalf("write %#x permissions %d retired %d", c.X[0], mode, n)
			}
			c.PC = 0
			if n := e.Run(&c, m); (n == 1) != m.read || m.read && c.X[2] != binary.LittleEndian.Uint64(last) {
				t.Fatalf("read %#x permissions %d retired %d", c.X[0], mode, n)
			}
			// A different page in the same slot has no permissions.
			c.X[0] ^= 1 << 42
			for _, pc := range []uint64{0, 8} {
				c.PC = pc
				if n := e.Run(&c, m); n != 0 || c.PC != pc {
					t.Fatalf("alias %#x at pc %d retired %d", c.X[0], pc, n)
				}
			}
		}
	}
}

func TestAMD64HotPageHints(t *testing.T) {
	const load, store, data = pageSize, pageSize + 8, 2 * pageSize
	s := mappedProgram(t, 0xf9400022) // LDR X2,[X1]
	if !s.Put32(store, 0xf9000022) || !s.Put32(store+4, 0xd4000001) ||
		!s.Map(data, pageSize, memory.Read|memory.Write, false) || !s.Put64(data, 41) {
		t.Fatal("map STR X2,[X1] and data")
	}
	child := s.Fork()
	e := newEngine(t)
	e.table.blocks = 1 << 20
	e.resolvePage(load, s).visits = new([pageSize / 4]uint8)
	run := func(pc, addr, x2, want uint64, steps int) {
		t.Helper()
		c := arm64.CPU{PC: pc}
		c.X[1], c.X[2] = addr, x2
		if n := e.Run(&c, s); n != steps || c.PC != pc+4*uint64(steps) || c.X[2] != want {
			t.Fatalf("pc=%x addr=%x n=%d next=%x x2=%x want=%x", pc, addr, n, c.PC, c.X[2], want)
		}
	}
	run(load, data, 0, 41, 1)
	// Confirm that the second load can run without consulting the main TLB.
	clear(e.table.pages[:])
	run(load, data, 0, 41, 1)
	if e.table.pages[data/pageSize].tag != 0 {
		t.Fatal("did not use the last page")
	}
	// A store detaches the parent's copy. The old load hint must not survive.
	run(store, data, 42, 42, 1)
	run(load, data, 0, 42, 1)
	if child.Uint64(data) != 41 {
		t.Fatal("store modified child's private page")
	}
	run(load, data+pageSize-7, 15, 15, 0)
	run(store, data+pageSize-8, 43, 43, 1)
	run(load, data+pageSize-8, 0, 43, 1)
	if !s.Protect(data, pageSize, memory.Read) {
		t.Fatal("protect data")
	}
	e.InvalidateMemory()
	run(store, data, 44, 44, 0)
	run(load, data, 0, 42, 1)
	run(load, 0, 1, 0, 1)
	run(load, ^uint64(7), 77, 77, 0)
}

func TestAMD64FlagLiveness(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	// Removing the dead SBCS flag capture moves the CMP and CCMP.
	// Reload W16 even if its old store offset now matches the end of CMP.
	m.code = []uint32{0x7a000030, 0x6b1f03ff, 0x7a5fa20a}
	compare(t, e, m, arm64.CPU{X: [32]uint64{1: 3}, NZCV: 0x70000000})
	rng := rand.New(rand.NewPCG(511, 761))
	for range 300 {
		c := arm64.CPU{NZCV: rng.Uint64() & 0xf0000000}
		c.X[0], c.X[1] = rng.Uint64(), rng.Uint64()
		m.code = m.code[:0]
		for range 8 {
			producer := [...]uint32{0xeb01001f, 0x2b01001f, 0xea01001f, 0xf100041f, 0x71000400}
			consumer := [...]uint32{0x54000040, 0x9a810002, 0x7a410800, 0x9a010003, 0xb4000040, 0x36000041}
			op := consumer[rng.IntN(len(consumer))]
			switch op {
			case 0x54000040:
				op |= rng.Uint32() & 15
			case 0x9a810002, 0x7a410800:
				op |= rng.Uint32() & 0xf000
			}
			m.code = append(m.code, producer[rng.IntN(len(producer))], op, 0x91000400)
		}
		compare(t, e, m, c)
	}
	// A fault between two flag definitions must expose the first one.
	m.code = []uint32{0xf100041f, 0x54000060, 0xf9400022, 0xf100081f}
	e.Invalidate()
	c := arm64.CPU{}
	c.X[1] = 3 * pageSize
	if n := e.Run(&c, m); n != 2 || c.PC != 8 || c.NZCV != 0x80000000 {
		t.Fatalf("fault retired %d pc=%x nzcv=%x", n, c.PC, c.NZCV)
	}
}

type amd64Program struct {
	testMemory
	page [pageSize]byte
}

func (m *amd64Program) CodePage(pc uint64) *[pageSize]byte {
	if pc >= pageSize {
		return nil
	}
	return &m.page
}

func TestAMD64MemoryWindow(t *testing.T) {
	e := newEngine(t)
	for _, sp := range []uint64{pageSize, pageSize + 1, pageSize + 24, pageSize + 95, pageSize + 96} {
		m := new(amd64Program)
		m.code = []uint32{
			// Save and restore a frame, including ascending and descending accesses.
			0xa9ba53f3, 0x910003fd, 0xa9015bf5, 0xa90263f7, 0xf9002ff9,
			0xf9402fe4, 0xa9421be5, 0xa94123e7, 0xa8c62be9,
			// STR; ADD X0,X0,#256; STR. The second address needs a fresh translation.
			0xf9000003, 0x91040000, 0xf9000404,
			// Switch the direction of access without changing the base.
			0xf9400040, 0xf9403443, 0xf9000445, 0xf9000846,
		}
		for i, op := range m.code {
			binary.LittleEndian.PutUint32(m.page[4*i:], op)
		}
		var c arm64.CPU
		for i := range c.X {
			c.X[i] = uint64(i+1) * 37
		}
		c.X[31] = sp
		ref, other := c, m.testMemory
		for _, op := range m.code {
			if err := ref.Step(op, &other); err != nil {
				t.Fatal(err)
			}
		}
		e.Invalidate()
		for i := 0; i < len(m.code); {
			n := e.Run(&c, m)
			if n == 0 {
				if sp%pageSize == 0 || sp%pageSize >= 96 {
					t.Fatalf("unexpected fallback at %#x", c.PC)
				}
				if err := c.Step(m.code[i], m); err != nil {
					t.Fatal(err)
				}
				n = 1
			}
			i += n
		}
		if c.X != ref.X || c.PC != ref.PC || m.data != other.data {
			t.Fatalf("sp=%#x registers=%x expected=%x", sp, c.X, ref.X)
		}
	}
}

func TestAMD64ConditionalCompare(t *testing.T) {
	e := newEngine(t)
	// LEA implements the non-flag-setting SUB between CMP and CCMP.
	m := &testMemory{code: []uint32{0x7100b81f, 0x5100c001, 0x7a491820, 0x1a818043}}
	for _, v := range []uint64{0, 45, 46, 47, 48, 49, 57, 58, 1 << 31, ^uint64(0)} {
		c := arm64.CPU{}
		c.X[0], c.X[2] = v, 123
		compare(t, e, m, c)
	}
}

func TestAMD64Arithmetic(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	rng := rand.New(rand.NewPCG(942, 713))
	ops := []uint32{
		0x13800000, 0x93c0f400, 0x8b204000, 0x8b206000, 0x8b20a800, 0xeb20c000,
		0x1ac02000, 0x9ac02400, 0x9ac02800, 0x1ac02c00, 0x9b207c00, 0x9ba00000,
		0x9b400000 | 31<<10, 0x9bc00000 | 31<<10, 0x5a800400, 0x9a000000, 0xfa000000,
		0x7a400800, 0x3a400000, 0xfa400000, 0x6b00001f, 0xeb00001f,
	}
	for range 100 {
		c := arm64.CPU{NZCV: rng.Uint64() & 0xf0000000}
		for i := range c.X {
			c.X[i] = rng.Uint64()
		}
		m.code = m.code[:0]
		for range 24 {
			op := ops[rng.IntN(len(ops))] | rng.Uint32()&0x1f03ff
			if op&0x3fe00000 == 0x3a400000 {
				op &^= 16
				op |= rng.Uint32() & 0xf000
			}
			m.code = append(m.code, op)
		}
		compare(t, e, m, c)
	}
	for cc := range uint32(16) {
		for _, op := range []uint32{0xeb01001f, 0x2b01001f, 0xea01001f} {
			m.code = []uint32{op, 0x54000040 | cc, 0x91000442}
			for _, v := range []uint64{0, 1, 1 << 31, 1 << 63, ^uint64(0)} {
				c := arm64.CPU{}
				c.X[0], c.X[1] = v, 1
				compare(t, e, m, c)
			}
		}
	}
}

func TestAMD64ScalarAndVector(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	for _, op := range []uint32{0x9eaf0060, 0x9e670040, 0x9e660021, 0x1e270020, 0x1e6021f0, 0x1e6021f8, 0x1e60400f, 0x4ea01c01, 0x4ea11c02, 0x6f00e401, 0x7e612c02, 0xd53b440a, 0xd53b442a} {
		m.code = []uint32{op}
		for _, value := range []float64{0, 1, -1, math.NaN(), math.Inf(1)} {
			c := arm64.CPU{FPCR: 5, FPSR: 8}
			c.X[1], c.X[2], c.X[3] = 0x123456788, 89, 100
			binary.LittleEndian.PutUint64(c.V[0][:], math.Float64bits(value))
			c.V[0][8], c.V[1][0], c.V[2][10] = 99, 10, 254
			want, got := c, c
			e.Invalidate()
			if err := want.Step(op, m); err != nil {
				t.Fatal(err)
			}
			if n := e.Run(&got, m); n != 1 || got.NZCV != want.NZCV || got.FPSR != want.FPSR || got.X != want.X || got.V != want.V {
				t.Fatalf("op %08x value %v steps %d NZCV %x/%x FPSR %x/%x", op, value, n, got.NZCV, want.NZCV, got.FPSR, want.FPSR)
			}
		}
	}
}

func TestAMD64IntegerEdges(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{}
	edges := []uint64{0, 1, 0x80000000, 0xffffffff, 1 << 63, ^uint64(0), 0x12345678abcdef09}
	for _, sf := range []uint32{0, 1 << 31} {
		m.code = []uint32{
			sf | 0x1ac10802, sf | 0x1ac10c03, sf | 0x5ac00004,
			sf | 0x5ac00405, sf | 0x5ac00806, sf | 0x5ac01007,
			sf | 0x5ac01408, 0xdac00c09, 0x1e620001, 0x1e630002, 0x9e620003,
		}
		for _, dividend := range edges {
			for _, divisor := range edges {
				c := arm64.CPU{NZCV: 0xa0000000}
				c.X[0], c.X[1] = dividend, divisor
				compare(t, e, m, c)
			}
		}
	}
}
