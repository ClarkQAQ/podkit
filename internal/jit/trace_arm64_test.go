package jit

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestNativePageGuards(t *testing.T) {
	const pages = 130
	s := memory.New(2)
	if !s.Map(0, pages*pageSize, memory.Read|memory.Write|memory.Exec, false) {
		t.Fatal("map program")
	}
	for i := range uint64(pages) {
		op := uint32(0x140003ff) // B next page
		if i == pages-1 {
			op = 0xd4000001
		}
		if !s.Put32(i*pageSize, 0x91000400) || !s.Put32(i*pageSize+4, op) {
			t.Fatal("write program")
		}
	}
	for _, reverse := range []bool{false, true} {
		var cache Cache
		t.Cleanup(cache.Close)
		a, b := sharedEngine(t, &cache), sharedEngine(t, &cache)
		for i := range uint64(pages) {
			if reverse {
				i = pages - 1 - i
			}
			if a.lookup(i*pageSize, s) == 0 {
				t.Fatalf("compile page %d", i)
			}
		}
		// No dispatch slots. Every edge must test the correct bit, including
		// the high halves of all bitmap words, and honor the budget.
		entry := a.lookup(0, s)
		for _, limit := range []uint64{0, 60, 126, 254, 512} {
			a.table.limit = limit
			c := arm64.CPU{}
			n := invoke(entry, &c, &a.table)
			if n != min(int(limit)+2, pages*2-1) || c.X[0] != min(limit/2+1, pages) {
				t.Fatalf("limit=%d n=%d x0=%d", limit, n, c.X[0])
			}
		}
		child := s.Fork()
		if !child.Put32(65*pageSize, 0x91000c00) {
			t.Fatal("rewrite target")
		}
		for _, tc := range []struct {
			e     *Engine
			image *memory.Space
			want  uint64
		}{
			{b, child, pages + 2}, {a, s, pages}, {a, child, pages + 2}, {b, s, pages}, {a, s, pages},
		} {
			tc.e.Invalidate()
			c := arm64.CPU{}
			if n := tc.e.Run(&c, tc.image); n != 2*pages-1 || c.X[0] != tc.want || c.PC != (pages-1)*pageSize+4 {
				t.Fatalf("reverse=%v n=%d pc=%x x0=%d want=%d", reverse, n, c.PC, c.X[0], tc.want)
			}
		}
		if cache.pageCount != pages+1 {
			t.Fatalf("compiled %d page versions", cache.pageCount)
		}
	}
}

func TestNativeTraceFault(t *testing.T) {
	e := newEngine(t)
	s := memory.New(1)
	s.Map(0, pageSize, memory.Read|memory.Write|memory.Exec, false)
	// BL target; SVC; ADD X1, X1, #1; LDR X2,[X0]; RET
	for i, op := range []uint32{0x94000002, 0xd4000001, 0x91000421, 0xf9400002, 0xd65f03c0} {
		s.Put32(uint64(i)*4, op)
	}
	c := arm64.CPU{}
	c.X[0] = pageSize
	if n := e.Run(&c, s); n != 2 || c.PC != 12 || c.X[1] != 1 || c.X[30] != 4 || e.compiled != 1 {
		t.Fatalf("fault n=%d pc=%x x1=%d lr=%x compiled=%d", n, c.PC, c.X[1], c.X[30], e.compiled)
	}
	s.Map(pageSize, pageSize, memory.Read|memory.Write, false)
	s.Put64(pageSize, 123)
	e.InvalidateMemory()
	if n := e.Run(&c, s); n != 2 || c.PC != 4 || c.X[1] != 1 || c.X[2] != 123 {
		t.Fatalf("resume n=%d pc=%x x1=%d x2=%d", n, c.PC, c.X[1], c.X[2])
	}
}

func TestNativeFold(t *testing.T) {
	e := newEngine(t)
	s := memory.New(1)
	s.Map(0, pageSize, memory.Read|memory.Write|memory.Exec, false)
	ops := []uint32{0x9ba17c02, 0x9b227c03, 0x8b558064} // UMULL, SMULL, ADD shifted
	for range 8 {
		ops = append(ops, 0x9ba37c4a, 0x9b247d4b, 0xab030162, 0x9a8a8183)
	}
	for i, op := range ops {
		s.Put32(uint64(i)*4, op)
	}
	probe := compiler{page: &codePage{offsets: &emptyOffsets, data: *s.CodePage(0)}}
	if !probe.fold() {
		t.Fatal("multiword arithmetic not folded")
	}
	for _, v := range []uint64{0, 1, 1 << 32, 1 << 63} {
		got := arm64.CPU{NZCV: 0xf0000000}
		for i := range got.X {
			got.X[i] = uint64(i+1) * 0x102030405060708
		}
		got.X[0], got.X[1], got.X[21] = v, v|1<<40, v
		want := got
		for _, op := range ops {
			if err := want.Step(op, s); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.Run(&got, s); n != len(ops) || got.X != want.X || got.PC != want.PC || got.NZCV != want.NZCV {
			t.Fatalf("v=%x n=%d regs=%x/%x flags=%x/%x", v, n, got.X, want.X, got.NZCV, want.NZCV)
		}
	}
}

func TestNativeBudgetRefill(t *testing.T) {
	e := newEngine(t)
	// ADC X0,X0,XZR; B start. Preserve carry and the block count across windows.
	m := &testMemory{code: []uint32{0x9a1f0000, 0x17ffffff}}
	entry := e.lookup(0, m)
	e.fast[0] = cachedBlock{1, entry}
	for _, limit := range []int{0, 1, nativeWindow - 1, nativeWindow, nativeWindow + 1, nativeWindow + 2, 2 * nativeWindow, 2*nativeWindow + 1, maxRun - maxInstructions} {
		c := arm64.CPU{NZCV: 0x30000000}
		before := e.table.blocks
		e.table.limit = uint64(limit)
		n := invoke(entry, &c, &e.table)
		want := uint64(limit/2 + 1)
		if n != int(want*2) || c.X[0] != want || c.PC != 0 || c.NZCV != 0x30000000 || e.table.blocks-before != want {
			t.Fatalf("limit=%d n=%d pc=%x x0=%d flags=%x blocks=%d", limit, n, c.PC, c.X[0], c.NZCV, e.table.blocks-before)
		}
	}
	// A key collision and a cached interpreter fallback end native execution.
	for _, slot := range []cachedBlock{{5, entry}, {1, 0}} {
		e.fast[0] = slot
		var c arm64.CPU
		if n := invoke(entry, &c, &e.table); n != nativeWindow+2 || c.PC != 0 {
			t.Fatalf("invalid slot %+v n=%d pc=%x", slot, n, c.PC)
		}
	}
}

func TestNativeRefillMiss(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: make([]uint32, nativeWindow+3)}
	for i := range m.code {
		m.code[i] = 0x91000400
	}
	m.code[nativeWindow+1] = 0xf9400022 // LDR X2,[X1] after crossing the budget boundary
	for pc := uint64(0); pc < uint64(len(m.code))*4; pc += maxInstructions * 4 {
		e.fast[pc/4] = cachedBlock{pc + 1, e.lookup(pc, m)}
	}
	const fault = (nativeWindow + 1) * 4
	e.fast[fault/4] = cachedBlock{fault + 1, e.lookup(fault, m)}
	e.table.limit = maxRun - maxInstructions
	var c arm64.CPU
	c.X[1] = 3 * pageSize
	n := invoke(e.fast[0].entry, &c, &e.table)
	if n != nativeWindow+1 || c.PC != fault || c.X[0] != nativeWindow+1 || e.table.addr != c.X[1] || e.table.miss != 8 || e.table.blocks != nativeWindow/maxInstructions+1 {
		t.Fatalf("miss n=%d pc=%x x0=%d addr=%x request=%d blocks=%d", n, c.PC, c.X[0], e.table.addr, e.table.miss, e.table.blocks)
	}
}

func TestTraceLinkRegister(t *testing.T) {
	e := newEngine(t)
	s := memory.New(1)
	s.Map(0, pageSize, memory.Read|memory.Write|memory.Exec, false)
	// LDR X0,[LR,#8]; BL target; SVC; LDR X1,[LR,#8]; SVC
	for i, op := range []uint32{0xf94007c0, 0x94000002, 0xd4000001, 0xf94007c1, 0xd4000001} {
		s.Put32(uint64(i)*4, op)
	}
	s.Put64(0x108, 42)
	c := arm64.CPU{}
	c.X[30] = 0x100
	if n := e.Run(&c, s); n != 3 || c.PC != 16 || c.X[30] != 8 || c.X[0] != 42 || c.X[1] != 0xd4000001 {
		t.Fatalf("n=%d pc=%x lr=%x x0=%d x1=%x", n, c.PC, c.X[30], c.X[0], c.X[1])
	}
}

func TestNativeHotConditional(t *testing.T) {
	for _, branch := range []uint32{0x54000060, 0xb4000060, 0x36000060} {
		e := newEngine(t)
		s := memory.New(1)
		s.Map(0, pageSize, memory.Read|memory.Write|memory.Exec, false)
		// B.EQ/CBZ/TBZ target; MOV X1,#2; B end; target: MOV X1,#1; end: ADD X1,X1,#1
		for i, op := range []uint32{branch, 0xd2800041, 0x14000002, 0xd2800021, 0x91000421} {
			s.Put32(uint64(i)*4, op)
		}
		p := &codePage{offsets: &emptyOffsets, data: *s.CodePage(0), visits: new([pageSize / 4]uint8), pageID: 1}
		p.visits[0], p.visits[3] = 10, 10
		e.dispatch.pages[0] = p
		if e.lookup(0, s) == 0 || len(p.links[3]) != 0 {
			t.Fatal("did not inline hot target")
		}
		for _, v := range []uint64{0, 1, 0} {
			c := arm64.CPU{NZCV: (1 - v) << 30}
			c.X[0] = v
			if n := e.Run(&c, s); n != int(3+v) || c.PC != 20 || c.X[1] != 2+v {
				t.Fatalf("branch=%08x x0=%d n=%d pc=%x x1=%d", branch, v, n, c.PC, c.X[1])
			}
		}
	}
}
