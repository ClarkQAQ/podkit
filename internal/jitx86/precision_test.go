package jitx86

import (
	"sync"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func runUntilNative(t *testing.T, e *Engine, c *x86.CPU, m Memory, budget int) int {
	t.Helper()
	for range compileThreshold + 3 {
		if n := e.Run(c, m, budget); n > 0 {
			return n
		}
	}
	t.Fatalf("no native execution at %#x", c.RIP)
	return 0
}

func TestCompilationDoesNotFetchFollowingPage(t *testing.T) {
	m := memory.New(1)
	defer m.Release()
	if !m.Map(0x1000, 4096, memory.Read|memory.Exec, false) || !m.Load(0x1ffd, []byte{0x31, 0xc0, 0x48}) {
		t.Fatal("map code")
	}
	m.Fault = 0xdeadbeef
	e := new(Engine)
	defer e.Close()
	c := x86.CPU{RIP: 0x1ffd}
	c.R[0] = 1
	n := runUntilNative(t, e, &c, m, 1)
	if m.Fault != 0xdeadbeef {
		t.Fatalf("translation raised a speculative fault at %#x", m.Fault)
	}
	if n != 1 || c.RIP != 0x1fff || c.R[0] != 0 {
		t.Fatal(n, c)
	}
	if err := c.Step(m); err != x86.ErrFault || m.Fault != 0x2000 || c.RIP != 0x1fff {
		t.Fatal(c.RIP, m.Fault, err)
	}
}

func TestPreciseCrossPageStore(t *testing.T) {
	for _, code := range [][]byte{
		{0x48, 0x89, 0x07},    // MOV [rdi],rax
		{0x48, 0x83, 0x07, 1}, // ADD [rdi],1
		{0x0f, 0x11, 0x07},    // MOVUPS [rdi],xmm0
		{0x50},                // PUSH rax
	} {
		m := memory.New(1)
		defer m.Release()
		raw := append([]byte{0x48, 0xff, 0xc0}, code...)
		raw = append(raw, 0x0f, 0x05)
		if !m.Map(0x1000, 4096, 5, false) || !m.Load(0x1000, raw) || !m.Map(0x2000, 4096, 3, false) || !m.Map(0x3000, 4096, 1, false) || !m.Put64(0x2ff8, 0xffffffffffffffff) {
			t.Fatal("setup")
		}
		e := new(Engine)
		defer e.Close()
		c := x86.CPU{RIP: 0x1000, RFLAGS: 0x203}
		c.R[4], c.R[7] = 0x3004, 0x2ffc
		want := c
		if err := want.Step(m); err != nil {
			t.Fatal(err)
		}
		n := runUntilNative(t, e, &c, m, 8)
		if n != 1 || c != want || m.Uint64(0x2ff8) != ^uint64(0) {
			t.Fatalf("%x before fault n=%d rip=%x data=%x", code, n, c.RIP, m.Uint64(0x2ff8))
		}
		err := c.Step(m)
		changed := c.RIP != want.RIP || c.R != want.R || c.RFLAGS != want.RFLAGS || c.XMM != want.XMM
		if err != x86.ErrFault || m.Fault != 0x3000 || changed || m.Uint64(0x2ff8) != ^uint64(0) {
			t.Fatalf("%x err=%v fault=%x rip=%x data=%x", code, err, m.Fault, c.RIP, m.Uint64(0x2ff8))
		}
	}
}

func TestConcurrentAtomicsStopBeforeCommit(t *testing.T) {
	for _, op := range [][]byte{
		{0xf0, 0x48, 0x83, 0x07, 1},
		{0x48, 0x87, 0x07},
		{0xf0, 0x48, 0x0f, 0xb1, 0x17},
	} {
		m := memory.New(1)
		defer m.Release()
		raw := append([]byte{0x48, 0xff, 0xc0}, op...)
		if !m.Map(4096, 4096, 5, false) || !m.Load(4096, raw) || !m.Map(8192, 4096, 3, false) || !m.Put64(8192, 1) {
			t.Fatal("setup")
		}
		v := m.View()
		var cache Cache
		defer cache.Close()
		e := cache.Engine()
		defer e.Close()
		c := x86.CPU{RIP: 4096, RFLAGS: 0x202}
		c.R[7], c.R[2] = 8192, 10
		n := runUntilNative(t, e, &c, &v, 8)
		if n != 1 || c.RIP != 4099 || c.R[0] != 1 || m.Uint64(8192) != 1 {
			t.Fatalf("%x retired=%d rip=%x rax=%x memory=%x", op, n, c.RIP, c.R[0], m.Uint64(8192))
		}
		before := c
		if c.StepParallel(&v) == nil || c != before || m.Uint64(8192) != 1 {
			t.Fatalf("parallel execution committed atomic instruction %x", op)
		}
	}
}

func TestWriteOnlyPageCannotBeReadByNativeRMW(t *testing.T) {
	m := memory.New(1)
	defer m.Release()
	if !m.Map(4096, 4096, 5, false) || !m.Load(4096, []byte{0x48, 0x83, 0x07, 1, 0x0f, 0x05}) || !m.Map(8192, 4096, memory.Write, false) || !m.Put64(8192, 9) {
		t.Fatal("setup")
	}
	e := new(Engine)
	defer e.Close()
	c := x86.CPU{RIP: 4096, RFLAGS: 0x203}
	c.R[7] = 8192
	want := c
	if err := want.Step(m); err != x86.ErrFault || m.Fault != 8192 {
		t.Fatal("interpreter", err, m.Fault)
	}
	for range compileThreshold + 3 {
		if n := e.Run(&c, m, 2); n != 0 || c != want {
			t.Fatalf("write-only RMW retired %d, rip=%x", n, c.RIP)
		}
	}
	if !m.Protect(8192, 4096, memory.Read) || m.Uint64(8192) != 9 {
		t.Fatal("faulting instruction wrote memory")
	}
}

// All slots use the same code and guest address. Host page pointers must
// remain private to a slot, and must not outlive Close, even on cache hits.
func TestParallelCachePrivateDataAfterClose(t *testing.T) {
	var cache Cache
	defer cache.Close()
	var group sync.WaitGroup
	for slot := range 4 {
		group.Go(func() {
			e := cache.Engine()
			defer e.Close()
			for pass := range 2 {
				m := memory.New(1)
				defer m.Release()
				value := uint64(10*slot + pass + 1)
				code := []byte{0x48, 0x8b, 0x07, 0x48, 0x89, 0x4f, 8, 0x0f, 0x05} // load and store on the same page
				if !m.Map(4096, 4096, 5, false) || !m.Load(4096, code) || !m.Map(8192, 4096, 3, false) || !m.Put64(8192, value) {
					t.Error("map")
					return
				}
				view := m.View()
				c := x86.CPU{RIP: 4096, RFLAGS: 0x202}
				c.R[1], c.R[7] = value+1, 8192
				for range compileThreshold + 3 {
					c.RIP = 4096
					if n := e.Run(&c, &view, 2); n == 2 {
						break
					}
				}
				if c.RIP != 4103 || c.R[0] != value || m.Uint64(8200) != value+1 {
					t.Errorf("slot=%d pass=%d RIP=%x RAX=%d store=%d", slot, pass, c.RIP, c.R[0], m.Uint64(8200))
					return
				}
				e.Close()
			}
		})
	}
	group.Wait()
}

func TestIndependentReadAndWriteTags(t *testing.T) {
	const a, b = 0x2000, 0x102000
	m := memory.New(4)
	defer m.Release()
	if !m.Map(a, 4096, 3, false) || !m.Map(b, 4096, 3, false) || !m.Put64(a, 17) || !m.Put64(b, 27) {
		t.Fatal("map")
	}
	child := m.Fork()
	defer child.Release()
	e := new(Engine)
	defer e.Close()
	fill := func(addr, access uint64) {
		t.Helper()
		e.table.addr, e.table.size, e.table.write = addr, 8, access
		if !e.fill(child) {
			t.Fatal("fill", addr, access)
		}
	}
	line := &e.table.pages[(a>>12)&255]
	fill(a, 0)
	old := line.read
	fill(b, 1)
	if line.readTag != translationTag(a) || line.writeTag != translationTag(b) || line.read != old {
		t.Fatal("colliding independent access evicted a read")
	}
	fill(a, 1)
	if line.readTag != 0 || line.writeTag != translationTag(a) || line.write == old {
		t.Fatal("COW kept stale read")
	}
	fill(a, 0)
	if line.read != line.write || line.readTag != line.writeTag {
		t.Fatal("stale read after COW")
	}
	e.Begin()
	if *line != (translation{}) {
		t.Fatal("new turn kept stale mappings")
	}
}

func TestBeginSpaceTranslations(t *testing.T) {
	m := memory.New(1)
	defer m.Release()
	const data = 0x2000
	if !m.Map(data, 4096, 3, false) || !m.Put64(data, 19) {
		t.Fatal("map")
	}
	e := new(Engine)
	defer e.Close()
	line := func() translation { return e.activeTable().pages[data>>12] }
	fill := func(m *memory.Space) {
		t.Helper()
		e.BeginSpace(m)
		table := e.activeTable()
		table.addr, table.size, table.write = data, 8, 1
		if !e.fill(m) || line().writeTag == 0 {
			t.Fatal("no translation")
		}
	}
	check := func(m *memory.Space) {
		t.Helper()
		e.BeginSpace(m)
		if line() != (translation{}) {
			t.Fatal("stale pointer")
		}
	}
	fill(m)
	e.BeginSpace(m)
	if line().writeTag == 0 {
		t.Fatal("translation was not retained")
	}
	child := m.Fork()
	defer child.Release()
	check(m)
	fill(m)
	parent := line()
	check(child)
	fill(child)
	if line().write == parent.write {
		t.Fatal("child and parent still share a writable translation")
	}
	e.BeginSpace(m)
	if line() != parent || parent.readTag == 0 || parent.read != parent.write {
		t.Fatal("lost private translation after COW")
	}
	if !m.Protect(data, 4096, 1) {
		t.Fatal("protect")
	}
	check(m)
	table := e.activeTable()
	table.addr, table.size, table.write = data, 8, 1
	if e.fill(m) {
		t.Fatal("stale write permission")
	}
}

func TestPrivateWriteTranslationPermissions(t *testing.T) {
	const a, b = 0x2000, 0x3000
	m := memory.New(1)
	defer m.Release()
	if !m.Map(a, 4096, memory.Write, false) || !m.Map(b, 4096, memory.Read|memory.Write, false) {
		t.Fatal("map")
	}
	e := new(Engine)
	defer e.Close()
	e.BeginSpace(m)
	tbl := e.activeTable()
	tbl.addr, tbl.size, tbl.write = a, 8, 1
	if !e.fill(m) || tbl.pages[a>>12].readTag != 0 {
		t.Fatal("write to a write-only page permitted a read")
	}
	if !m.Protect(a, 4096, memory.Read) {
		t.Fatal("protect")
	}
	// Filling another page must not acknowledge an earlier mapping change.
	tbl.addr, tbl.size = b, 8
	if !e.fill(m) {
		t.Fatal("fill")
	}
	e.BeginSpace(m)
	if tbl.pages[a>>12].writeTag != 0 {
		t.Fatal("retained stale write after protection change")
	}
}

func TestSplitInstructionRevalidatesNextPage(t *testing.T) {
	m := memory.New(1)
	defer m.Release()
	e := new(Engine)
	defer e.Close()
	if !m.Map(0x1000, 8192, 7, false) || !m.Load(0x1ffd, []byte{0x48, 0x83, 0xc0, 1}) {
		t.Fatal("map")
	}
	for _, value := range []byte{1, 2, 1} {
		if !m.Write(0x2000, []byte{value}) {
			t.Fatal("rewrite")
		}
		c := x86.CPU{RIP: 0x1ffd, RFLAGS: 0x202}
		if n := runUntilNative(t, e, &c, m, 1); n != 1 || c.RIP != 0x2001 || c.R[0] != uint64(value) {
			t.Fatal(n, c.RIP, c.R[0])
		}
	}
	if e.Compiled != 2 || !m.Protect(0x2000, 4096, memory.Read) {
		t.Fatal("compiled", e.Compiled)
	}
	m.Fault = 123
	c := x86.CPU{RIP: 0x1ffd, RFLAGS: 0x202}
	if n := e.Run(&c, m, 1); n != 0 || c.RIP != 0x1ffd || m.Fault != 123 {
		t.Fatal(n, c.RIP, m.Fault)
	}
	if err := c.Step(m); err != x86.ErrFault || m.Fault != 0x2000 {
		t.Fatal(err, m.Fault)
	}
}

func TestSerialSpaceSwitch(t *testing.T) {
	const addr = 0x2000
	e := new(Engine)
	defer e.Close()
	var spaces [4]*memory.Space
	var cached [4]translation
	for i := range spaces {
		m := memory.New(1)
		defer m.Release()
		if !m.Map(addr, 4096, memory.Read|memory.Write, false) || !m.Put64(addr, uint64(i)) {
			t.Fatal("map")
		}
		spaces[i] = m
		e.BeginSpace(m)
		tbl := e.activeTable()
		tbl.addr, tbl.size, tbl.write = addr, 8, 1
		if !e.fill(m) {
			t.Fatal("fill")
		}
		cached[i] = tbl.pages[addr>>12]
	}
	for i, m := range spaces {
		e.BeginSpace(m)
		if e.activeTable().pages[addr>>12] != cached[i] {
			t.Fatalf("lost space %d", i)
		}
	}
	// Change permissions while another address space is running.
	if !spaces[0].Protect(addr, 4096, memory.Read) {
		t.Fatal("protect")
	}
	e.BeginSpace(spaces[0])
	if e.activeTable().pages[addr>>12].writeTag != 0 {
		t.Fatal("stale write after switch")
	}
	e.Begin()
	e.BeginSpace(spaces[1])
	if e.activeTable().pages[addr>>12].writeTag != 0 {
		t.Fatal("stale write after reset")
	}
	for _, m := range spaces {
		e.BeginSpace(m)
	}
	extra := memory.New(1)
	defer extra.Release()
	e.BeginSpace(extra)
	if e.activeTable().pages[addr>>12] != (translation{}) {
		t.Fatal("reused another address space's translation")
	}
}
