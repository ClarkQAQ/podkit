package jit

import (
	"encoding/binary"
	"math"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestNativeLayout(t *testing.T) {
	var table tlb
	var cpu arm64.CPU
	if pcOffset != 256 || flagsOffset != 264 || vectorOffset != 272 ||
		unsafe.Offsetof(cpu.FPCR) != 792 || unsafe.Offsetof(cpu.FPSR) != 800 ||
		unsafe.Offsetof(cpu.ExclusiveAddr) != 808 || unsafe.Offsetof(cpu.ExclusiveData) != 816 || unsafe.Offsetof(cpu.ExclusiveSize) != 832 ||
		unsafe.Offsetof(table.miss) != 8192 || unsafe.Offsetof(table.addr) != 8200 ||
		unsafe.Offsetof(table.blocks) != 8208 || unsafe.Offsetof(table.fast) != 8216 ||
		unsafe.Offsetof(table.limit) != 8224 || unsafe.Offsetof(table.valid) != 8232 ||
		fastSize != 16384 || unsafe.Sizeof(cachedBlock{}) != 16 || nativeWindow != 1984 {
		t.Fatal("arm64 entry stub layout no longer matches CPU or TLB")
	}
}

func TestNativeLocalChain(t *testing.T) {
	// ADD X0,X0,#1; B next; SUBS X2,X2,#1; B.NE start
	m := &testMemory{code: []uint32{0x91000400, 0x14000001, 0xf1000442, 0x54ffffa1}}
	for _, gap := range []int{0, 1 << 16} {
		e := newEngine(t)
		entry := e.lookup(0, m)
		e.used += gap
		e.lookup(8, m)
		// No dispatch entries. Only same-page branches can find this loop.
		c := arm64.CPU{}
		c.X[2] = maxRun
		e.table.limit = nativeWindow
		n := invoke(entry, &c, &e.table)
		if n != nativeWindow+2 || e.table.blocks != uint64(n/2) || c.PC != 8 || c.X[0] != uint64(n/4+1) || c.X[2] != uint64(maxRun-n/4) {
			t.Fatalf("gap=%d n=%d blocks=%d pc=%x x0=%d x2=%d", gap, n, e.table.blocks, c.PC, c.X[0], c.X[2])
		}
		e.table.limit = 0
		if n := invoke(entry, &c, &e.table); n != 2 || c.PC != 8 {
			t.Fatalf("zero budget: n=%d pc=%x", n, c.PC)
		}
	}
}

func TestNativeFallthrough(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: make([]uint32, maxRun)}
	for i := range m.code {
		m.code[i] = 0x910006f7 // ADD X23,X23,#1
	}
	c := arm64.CPU{}
	if n := e.Run(&c, m); n != maxRun || c.PC != maxRun*4 || c.X[23] != maxRun {
		t.Fatalf("first run: n=%d pc=%x x23=%d", n, c.PC, c.X[23])
	}
	c.PC = 0
	e.table.limit = maxRun - maxInstructions
	before := e.table.blocks
	n := invoke(e.fast[0].entry, &c, &e.table)
	if n != maxRun || c.PC != maxRun*4 || c.X[23] != 2*maxRun || e.table.blocks-before != maxRun/maxInstructions {
		t.Fatalf("linked run: n=%d pc=%x x23=%d blocks=%d", n, c.PC, c.X[23], e.table.blocks-before)
	}
}

func TestNativePermissionTags(t *testing.T) {
	e := newEngine(t)
	m := memory.New(1)
	const code = pageSize
	const alias = uint64(256) * pageSize // Same TLB slot as page zero.
	m.Map(code, pageSize, memory.Read|memory.Exec, false)
	m.Map(0, pageSize, memory.Write, false)
	m.Map(alias, pageSize, memory.Read, false)
	var ops [16]byte
	for i, op := range []uint32{0xf9000020, 0xf9400059, 0xf9000439, 0xf9400020} {
		binary.LittleEndian.PutUint32(ops[i*4:], op)
	}
	m.Load(code, ops[:])
	m.Load(alias, []byte{42})
	c := arm64.CPU{PC: code}
	c.X[0], c.X[2] = 17, alias
	if n := e.Run(&c, m); n != 3 || c.X[25] != 42 || c.PC != code+12 {
		t.Fatalf("write-only page read: n=%d pc=%x x25=%d", n, c.PC, c.X[25])
	}
	c.PC, c.X[1] = code, alias
	if n := e.Run(&c, m); n != 0 || c.PC != code || m.Uint64(alias) != 42 {
		t.Fatalf("read-only page write: n=%d pc=%x", n, c.PC)
	}
	m.Protect(0, pageSize, memory.Read)
	if m.Uint64(0) != 17 || m.Uint64(8) != 42 {
		t.Fatalf("page zero contains %d %d", m.Uint64(0), m.Uint64(8))
	}
}

func TestNativeCrossPage(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: make([]uint32, pageSize/4+1)}
	m.code[0], m.code[pageSize/4] = 0x14000400, 0x91000400
	target := e.lookup(pageSize, m)
	entry := e.lookup(0, m)
	e.table.limit = 64
	var c arm64.CPU
	if n := invoke(entry, &c, &e.table); n != 1 || c.PC != pageSize || c.X[0] != 0 {
		t.Fatalf("crossed into unvalidated page: n=%d pc=%x", n, c.PC)
	}
	e.fast[pageSize/4] = cachedBlock{key: pageSize + 1, entry: target}
	c.PC = 0
	if n := invoke(entry, &c, &e.table); n != 2 || c.PC != pageSize+4 || c.X[0] != 1 {
		t.Fatalf("dispatch miss: n=%d pc=%x", n, c.PC)
	}
}

func TestNativeIndirectBranch(t *testing.T) {
	const base = 0x7f000578c0
	m := new(highMemory)
	m.code = []uint32{0xd63f03c0, 0xd4000001, 0x91000400, 0xd65f03c0} // BLR X30, SVC, ADD, RET
	e := newEngine(t)
	entry := e.lookup(base, m)
	target := e.lookup(base+8, m)
	addr := uint64(base + 8)
	slot := &e.fast[(addr>>2^addr>>16)&(fastSize-1)]
	e.table.limit = 64
	c := arm64.CPU{PC: base}
	c.X[30] = addr
	*slot = cachedBlock{key: addr + 5, entry: target}
	if n := invoke(entry, &c, &e.table); n != 1 || c.PC != addr || c.X[30] != base+4 {
		t.Fatalf("key mismatch: n=%d pc=%x lr=%x", n, c.PC, c.X[30])
	}
	c.PC, c.X[30] = base, addr
	slot.key = addr + 1
	if n := invoke(entry, &c, &e.table); n != 3 || c.PC != base+4 || c.X[0] != 1 {
		t.Fatalf("indirect chain: n=%d pc=%x x0=%d", n, c.PC, c.X[0])
	}
	// Evict the regular dispatch entry. A full-key hit can still chain,
	// unless this invocation exhausted its budget or the cache was reset.
	*slot = cachedBlock{}
	run := func(dest, limit uint64, want int) {
		t.Helper()
		e.table.limit = limit
		c.PC, c.X[30] = base, dest
		if n := invoke(entry, &c, &e.table); n != want || n == 1 && c.PC != dest {
			t.Fatalf("target=%x limit=%d n=%d pc=%x", dest, limit, n, c.PC)
		}
	}
	run(addr, 64, 3)
	run(addr, 0, 1)
	run(addr+4, 64, 1)
	e.dispatch.clear(e.generation + 1)
	run(addr, 64, 1)
	run(^uint64(0), 64, 1)
}

func TestNativeLoadHint(t *testing.T) {
	const load, store = pageSize, pageSize + 8
	const a, alias = 2 * pageSize, 258 * pageSize
	s := mappedProgram(t, 0xf9400022) // LDR X2,[X1]
	defer s.Release()
	if !s.Put32(store, 0xf9000022) || !s.Put32(store+4, 0xd4000001) ||
		!s.Map(a, pageSize, memory.Read|memory.Write, false) || !s.Put64(a, 11) ||
		!s.Map(alias, pageSize, memory.Read|memory.Write, false) || !s.Put64(alias, 22) {
		t.Fatal("map data and store")
	}
	child := s.Fork()
	defer child.Release()
	e := newEngine(t)
	run := func(pc, addr, initial, want uint64, steps int) {
		t.Helper()
		c := arm64.CPU{PC: pc}
		c.X[1], c.X[2] = addr, initial
		n, fallback := e.RunUntilFallback(&c, s, 64)
		if n != steps || !fallback || c.PC != pc+uint64(steps)*4 || c.X[2] != want {
			t.Fatalf("pc=%x addr=%x n=%d next=%x x2=%d fallback=%v", pc, addr, n, c.PC, c.X[2], fallback)
		}
	}
	run(load, a, 0, 11, 1)
	clear(e.table.pages[:])
	run(load, a, 0, 11, 1)
	if e.table.pages[a/pageSize].tag != 0 {
		t.Fatal("warm load used the regular TLB")
	}
	run(load, alias, 0, 22, 1)
	run(load, a, 0, 11, 1)
	run(load, a+pageSize-4, 33, 33, 0)
	run(store, a, 44, 44, 1)
	run(load, a, 0, 44, 1)
	if child.Uint64(a) != 11 {
		t.Fatal("copy-on-write affected child")
	}
	if !s.Protect(a, pageSize, memory.Write) {
		t.Fatal("change protection")
	}
	e.InvalidateMemory()
	run(load, a, 55, 55, 0)
	run(load, ^uint64(7), 66, 66, 0)
}

func TestNativeReadPrefetch(t *testing.T) {
	const p = pageSize
	const rw = memory.Read | memory.Write
	s := memory.New(2)
	defer s.Release()
	if !s.Map(0, 3*p, rw, false) || !s.Map(3*p, p, rw, true) ||
		!s.Map(4*p, 2*p, rw, false) || !s.Map(261*p, p, rw, false) {
		t.Fatal("map neighbours")
	}
	for _, i := range []uint64{0, 1, 2, 3, 5, 261} {
		if !s.Put64(i*p, i+1) {
			t.Fatal("seed page", i)
		}
	}
	if !s.Protect(2*p, p, memory.Write) {
		t.Fatal("write-only page")
	}
	var table tlb
	fill := func(page uint64) {
		t.Helper()
		ptr := s.Pointer(page*p, p, false)
		if ptr == 0 {
			t.Fatal("missing page", page)
		}
		table.update(page, uint64(ptr), false, s)
	}
	fill(261)
	fill(0)
	if slot := table.pages[1]; slot.tag != ^uint64(1) || slot.read+p != uint64(s.Pointer(p, p, false)) || slot.write != 0 {
		t.Fatal("invalid neighbouring translation", slot)
	}
	for _, i := range []int{2, 3, 4, 6, 7} {
		if table.pages[i] != (translation{}) {
			t.Fatal("prefetched protected, shared, absent or lazy page", i)
		}
	}
	if s.PageAt(4*p).Data != nil || table.pages[5].tag != ^uint64(261) {
		t.Fatal("prefetch faulted a page or evicted an active translation")
	}
	clear(table.pages[:])
	s.Traps = map[uint64]memory.Trap{4 * p: {Missing: true}}
	defer func() { s.Traps = nil }()
	fill(0)
	if table.pages[1].tag != 0 {
		t.Fatal("prefetched a monitored address space")
	}
}

func TestNativeRegisters(t *testing.T) {
	e := newEngine(t)
	var c arm64.CPU
	for i := range c.X {
		c.X[i] = uint64(i+1) * 0x0102030405060708
		for j := range c.V[i] {
			c.V[i][j] = byte(i*19 + j)
		}
	}
	c.X[5], c.X[15] = math.Float64bits(1.25), math.Float64bits(3.5)
	m := &testMemory{code: []uint32{
		0x9e6701e3, 0x9eaf0163, 0x9eae007a, 0x9e6700a4, 0x1e642867, 0x1e6420e0,
		0x14000001, 0x1e64cc66, 0x1f460c88, 0x7e7d2f9c, 0x4e010ebf,
		0x4ea41c75, 0x4e183c71, 0xd53b420a, 0xd51b420a, 0xda90b60e,
		0xfa52a202, 0xfa1a03bb,
	}}
	compare(t, e, m, c)
}

func TestNativeWriteback(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{
		0xa8c131ab, 0xa98131ab, 0xa9c131ab, 0xf80085ab, 0xf84085ab,
		0xadc0b5ac, 0xacc131ad, 0xa9c12047, 0xd50b7423,
	}}
	for i := range m.data {
		m.data[i] = byte(i + 1)
	}
	var c arm64.CPU
	c.X[2], c.X[3], c.X[13] = 201, pageSize-1, 63
	compare(t, e, m, c)
	for _, op := range []uint32{0x29400000, 0x69400000, 0xa9400000, 0x2d400000, 0x6d400000, 0xad400000} {
		for _, regs := range [][2]uint32{{31, 31}, {11, 11}, {5, 16}, {16, 5}, {12, 18}} {
			m.code = []uint32{op | regs[0] | 13<<5 | regs[1]<<10}
			compare(t, e, m, c)
		}
	}
}

func TestNativeStackReuse(t *testing.T) {
	e := newEngine(t)
	var c arm64.CPU
	for r := range c.X {
		c.X[r] = uint64(r+1) * 0x0504030201
		for i := range c.V[r] {
			c.V[r][i] = byte(r*17 + i)
		}
	}
	c.X[31] = 1024
	m := &testMemory{code: []uint32{
		// Allocate a frame, spill and restore integer and vector registers.
		0xa9b87bfd, 0x910003fd, 0xa90153f3, 0xa9025bf5, 0xad0187e0,
		0xf9002beb, 0x390163ee, 0x7900b7ef, 0x3d801be3,
		0xa94153f3, 0xa9425bf5, 0xad4197e4, 0xf9402bea,
		0x394163ef, 0x7940b7ee, 0x3dc01be6, 0xa8c87bfd,
		// Changing SP or using the address scratch register invalidates reuse.
		0xa90153f3, 0x910043ff, 0xf9000be1,
		0xa9025bf5, 0x9b032c41, 0xf9000be1,
	}}
	compare(t, e, m, c)

	m = &testMemory{code: []uint32{0xa9b87bfd, 0xa9025bf5}}
	e.Invalidate()
	c.X[31] = pageSize + 96
	before := c
	if n := e.Run(&c, m); n != 0 || c.X != before.X || c.PC != 0 || m.data != [2 * pageSize]byte{} {
		t.Fatalf("cross-page group retired early: n=%d pc=%x sp=%x", n, c.PC, c.X[31])
	}
}

func TestNativeMissState(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0x9100058c, 0x14000001, 0xf1000442, 0xa8c131ab, 0x91000400}}
	var c arm64.CPU
	c.X[2], c.X[13] = 1, pageSize-8
	if n := e.Run(&c, m); n != 3 || c.PC != 12 || c.X[0] != 0 || c.X[12] != 1 || c.X[13] != pageSize-8 || c.NZCV != 0x60000000 {
		t.Fatalf("on fault: n=%d pc=%x regs=%x flags=%x", n, c.PC, c.X, c.NZCV)
	}
}

func TestNativeBranchExits(t *testing.T) {
	// CBZ X0,end; TBNZ X9,#0,end; CMP X2,#1; B.EQ end; ADD X3,X3,#1
	m := &testMemory{code: []uint32{0xb40000a0, 0x37000089, 0xf100045f, 0x54000040, 0x91000463, 0xd4000001}}
	e := newEngine(t)
	for _, tc := range []struct {
		x0, x9, x2 uint64
		n          int
	}{{0, 1, 0, 1}, {1, 1, 0, 2}, {1, 0, 1, 4}, {1, 0, 0, 5}} {
		c := arm64.CPU{NZCV: 0x90000000}
		c.X[0], c.X[9], c.X[2] = tc.x0, tc.x9, tc.x2
		before := e.table.blocks
		want := c
		n := e.Run(&c, m)
		for range tc.n {
			if err := want.Step(m.code[want.PC/4], m); err != nil {
				t.Fatal(err)
			}
		}
		if n != tc.n || c.PC != want.PC || c.X != want.X || c.NZCV != want.NZCV || e.table.blocks != before+1 {
			t.Fatalf("case %+v: n=%d pc=%x flags=%x x3=%d blocks=%d", tc, n, c.PC, c.NZCV, c.X[3], e.table.blocks-before)
		}
	}
}

func TestNativeGroupedAccess(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{
		// Reuse the base across loads, then overwrite it with ADD and LDR.
		0xf9400422, 0xf9405c23, 0x91010021, 0xf9400424, 0xf9400821, 0xf9400425,
		// Reload the cached stack slot on two changes of page.
		0xa9011fe6, 0x914007ff, 0xa90117e4, 0xa9412be9, 0xd14007ff, 0xa94133eb,
	}}
	var c arm64.CPU
	c.X[1], c.X[31] = 0x100, 0x200
	c.X[6], c.X[7] = 123, 456
	for i := range m.data {
		m.data[i] = byte(i * 23)
	}
	binary.LittleEndian.PutUint64(m.data[0x150:], 0x400)
	compare(t, e, m, c)
	// Both pages are now cached. A slot mismatch can stay in native code.
	before := e.table.blocks
	if n := e.Run(&c, m); n != len(m.code) || c.X[11] != 123 || c.X[12] != 456 || e.table.blocks != before+1 {
		t.Fatalf("warm stack slots: n=%d x11=%x x12=%x blocks=%d", n, c.X[11], c.X[12], e.table.blocks-before)
	}
}

func TestNativeOffsetPair(t *testing.T) {
	e := newEngine(t)
	var c arm64.CPU
	c.X[31] = pageSize - 16
	c.X[19], c.X[20], c.X[21], c.X[22] = 111, 222, 333, 444
	// The frame crosses a page, but every individual pair fits on one side.
	// Store forward from SP+16, then load in reverse and pop the frame.
	m := &testMemory{code: []uint32{
		0xa90153f3, 0xa9025bf5, 0xa9005bf5,
		0xa9420fe2, 0xa94107e0, 0xa8c11fe6,
	}}
	compare(t, e, m, c)
	// A 4-byte pair offset cannot be reused as an 8-byte scaled base.
	c.X[31] = 128
	m.code = []uint32{0x2900d3f3, 0xf9000bf5, 0x294087e0, 0xf9400be2}
	compare(t, e, m, c)

	e.Invalidate()
	c.X[31] = pageSize - 24
	m.code = []uint32{0xa90153f3}
	before := m.data
	if n := e.Run(&c, m); n != 0 || c.PC != 0 || m.data != before {
		t.Fatalf("partially committed a cross-page pair: n=%d pc=%#x", n, c.PC)
	}
}

func TestNativeGroupPermissionChange(t *testing.T) {
	// LDR X2,[X1,#8] then STR X3,[X1,#8] can share a span check but
	// must not share a permission check.
	s := mappedProgram(t, 0xf9400422)
	defer s.Release()
	const data = 2 * pageSize
	if !s.Put32(pageSize+4, 0xf9000423) || !s.Put32(pageSize+8, 0xd4000001) ||
		!s.Map(data, pageSize, memory.Read, false) {
		t.Fatal("map protected data")
	}
	e := newEngine(t)
	c := arm64.CPU{PC: pageSize}
	c.X[1], c.X[2], c.X[3] = data, 11, 44
	if n := e.Run(&c, s); n != 1 || c.PC != pageSize+4 || c.X[2] != 0 || s.Uint64(data+8) != 0 {
		t.Fatalf("write to a protected field: n=%d pc=%x x2=%d", n, c.PC, c.X[2])
	}
	if !s.Protect(data, pageSize, memory.Read|memory.Write) {
		t.Fatal("make data writable")
	}
	e.InvalidateMemory()
	c.PC = pageSize
	if n := e.Run(&c, s); n != 2 || s.Uint64(data+8) != 44 {
		t.Fatalf("store after mprotect: n=%d data=%d", n, s.Uint64(data+8))
	}
}

func TestNativeOrderedAndExclusive(t *testing.T) {
	e := newEngine(t)
	for size := range uint32(4) {
		width := size << 30
		m := &testMemory{code: []uint32{
			// STLR [X9]; DMB ISH; LDAR; LDAXR; STLXR; LDXR; STXR; PRFM
			width | 0x089ffd2a, 0xd5033bbf, width | 0x08dffd2b, width | 0x085ffd2c,
			width | 0x080dfd2e, width | 0x085f7d20, width | 0x08017d22, 0xf9800120,
		}}
		var c arm64.CPU
		c.NZCV = 0x70000000
		c.X[9] = 0x100
		c.X[2], c.X[10], c.X[14] = 0xabcdefab, 0x1020304050607080, 0xfedcba9876543210
		compare(t, e, m, c)
	}
}

func TestNativeReservation(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xc85ffc01, 0xd4000001, 0xc803fc02}}
	var c arm64.CPU
	c.X[2] = 37
	m.data[0] = 10
	if n := e.Run(&c, m); n != 1 || c.X[1] != 10 || c.ExclusiveAddr != 0 || c.ExclusiveSize != 8 || c.ExclusiveData[0] != 10 {
		t.Fatalf("reservation: n=%d read=%d addr=%x size=%d", n, c.X[1], c.ExclusiveAddr, c.ExclusiveSize)
	}
	m.data[0] = 11
	c.PC = 8
	if n := e.Run(&c, m); n != 1 || c.X[3] != 1 || c.ExclusiveSize != 0 || m.data[0] != 11 {
		t.Fatalf("intervening write: n=%d status=%d data=%d", n, c.X[3], m.data[0])
	}

	for _, pc := range []uint64{0, 8} {
		c.PC, c.X[0] = pc, 3
		before := c
		if n := e.Run(&c, m); n != 0 || c != before || m.data[0] != 11 {
			t.Fatalf("unaligned access: n=%d pc=%x data=%d", n, c.PC, m.data[0])
		}
	}
	c.PC, c.X[0] = 8, 0
	if n := e.Run(&c, m); n != 0 || c.PC != 8 {
		t.Fatalf("no reservation: n=%d pc=%x", n, c.PC)
	}
}
