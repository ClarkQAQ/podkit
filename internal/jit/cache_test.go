package jit

import (
	"runtime"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func sharedEngine(t *testing.T, cache *Cache) *Engine {
	t.Helper()
	e, err := cache.Engine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func mappedProgram(t *testing.T, op uint32) *memory.Space {
	t.Helper()
	s := memory.New(1)
	if !s.Map(0, 2*pageSize, memory.Read|memory.Write|memory.Exec, false) ||
		!s.Put32(pageSize-4, 0x14000001) || !s.Put32(pageSize, op) ||
		!s.Put32(pageSize+4, 0xd4000001) {
		t.Fatal("map program")
	}
	return s
}

func checkProgram(t *testing.T, e *Engine, s *memory.Space, value, compiled uint64) {
	t.Helper()
	c := arm64.CPU{PC: pageSize - 4}
	n := e.Run(&c, s)
	if n != 2 || c.PC != pageSize+4 || c.X[0] != value || e.compiled != compiled {
		t.Fatalf("n=%d pc=%x x0=%d compiled=%d", n, c.PC, c.X[0], e.compiled)
	}
}

func TestSharedTranslations(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	a, b := sharedEngine(t, &cache), sharedEngine(t, &cache)
	s := mappedProgram(t, 0xd2800140)
	checkProgram(t, a, s, 10, 2)
	child := s.Fork()
	checkProgram(t, b, child, 10, 0)
	if !child.Put32(pageSize, 0xd2800180) {
		t.Fatal("write to private executable page")
	}
	b.Invalidate()
	checkProgram(t, b, child, 12, 1)
	checkProgram(t, a, s, 10, 2)
	a.Close()
	b.Invalidate()
	checkProgram(t, b, mappedProgram(t, 0xd2800140), 10, 1)
	checkProgram(t, sharedEngine(t, &cache), child, 12, 0)
}

func TestSharedArenaRollover(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	a, b := sharedEngine(t, &cache), sharedEngine(t, &cache)
	s, other := mappedProgram(t, 0xd2800140), mappedProgram(t, 0xd2800180)
	checkProgram(t, a, s, 10, 2)
	cache.used = len(cache.arena)
	checkProgram(t, b, other, 12, 2)
	checkProgram(t, a, s, 10, 3)
	checkProgram(t, b, other, 12, 2)
}

func TestColdPromotion(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	e := sharedEngine(t, &cache)
	s := mappedProgram(t, 0xd2800140)
	cache.used, cache.threshold = eagerBytes, 2
	for i := range 3 {
		c := arm64.CPU{PC: pageSize}
		got := e.Run(&c, s)
		if i < 2 && (got != 0 || c.PC != pageSize) || i == 2 && (got != 1 || c.X[0] != 10) {
			t.Fatalf("visit %d n=%d pc=%x x0=%d", i, got, c.PC, c.X[0])
		}
	}
	if cache.pageCount != 1 || e.compiled != 1 {
		t.Fatal(cache.pageCount, e.compiled)
	}
}

func TestLazyOffsetTables(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	e := sharedEngine(t, &cache)
	cache.eagerLimit, cache.threshold = 0, 1
	s := mappedProgram(t, 0xd2800140)
	defer s.Release()
	const branch, target = pageSize - 4, pageSize
	for _, pc := range []uint64{branch, target} {
		if e.lookup(pc, s) != 0 || e.cold == nil || e.cold.offsets != &emptyOffsets || e.cold.offsets[pc%pageSize/4] != 0 {
			t.Fatalf("cold lookup at %#x allocated an offset table", pc)
		}
	}
	a, b := cache.pages[0], cache.pages[target]
	if e.lookup(branch, s) == 0 || a.offsets[branch/4] == 0 || b.offsets != &emptyOffsets {
		t.Fatal("compiling one page must leave its cold target unallocated")
	}
	if e.lookup(target, s) == 0 || b.offsets[0] == 0 || a.offsets == b.offsets {
		t.Fatal("compiled pages need independent offsets")
	}
	e.Close()
	runtime.GC()
	reused := sharedEngine(t, &cache)
	checkProgram(t, reused, s, 10, 0)

	// A private executable write must not reuse the original page's table.
	child := s.Fork()
	defer child.Release()
	if !child.Put32(target, 0xd2800180) {
		t.Fatal("rewrite child code")
	}
	reused.Invalidate()
	if reused.Run(&arm64.CPU{PC: target}, child) != 0 || reused.cold == nil || reused.cold.offsets != &emptyOffsets {
		t.Fatal("new page version inherited compiled entries")
	}
	checkProgram(t, reused, child, 12, 1)
	if cache.pages[target].offsets == b.offsets {
		t.Fatal("different code at the same address shared offsets")
	}
	reused.Invalidate()
	checkProgram(t, reused, s, 10, 1)
}

func TestFailedTranslationOffset(t *testing.T) {
	e := newEngine(t)
	s := mappedProgram(t, 0xd4000001) // SVC requires the interpreter.
	defer s.Release()
	if e.lookup(pageSize, s) != 0 || e.Cache.pages[pageSize].offsets[0] != ^uint32(0) {
		t.Fatal("failed translation did not record the fallback entry")
	}
	if emptyOffsets != (blockOffsets{}) {
		t.Fatal("a translation modified the shared zero table")
	}
	if e.lookup(pageSize, s) != 0 || e.compiled != 0 {
		t.Fatal("fallback entry resolved to executable code")
	}
}

func TestRecentPageCollision(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	e := sharedEngine(t, &cache)
	cache.eagerLimit, cache.threshold = 0, 1
	s := memory.New(4)
	const other = 257 * pageSize
	if e.recentPage(0) != e.recentPage(other) {
		t.Fatal("expected a collision")
	}
	for i, pc := range []uint64{0, other} {
		if !s.Map(pc, pageSize, memory.Read|memory.Write|memory.Exec, false) ||
			!s.Put32(pc, 0xd2800020+uint32(i)*32) || !s.Put32(pc+4, 0xd4000001) {
			t.Fatal("map code")
		}
	}
	for _, pc := range []uint64{0, other} {
		if n := e.Run(&arm64.CPU{PC: pc}, s); n != 0 || len(e.ColdCode()) == 0 {
			t.Fatalf("expected cold entry at %#x", pc)
		}
	}
	for i, pc := range []uint64{0, other} {
		c := arm64.CPU{PC: pc}
		if n := e.Run(&c, s); n != 1 || c.X[0] != uint64(i+1) {
			t.Fatalf("pc=%#x n=%d x0=%d", pc, n, c.X[0])
		}
	}
}

func TestSharedCodeIsInterpreted(t *testing.T) {
	e := newEngine(t)
	s := memory.New(1)
	if !s.Map(0, pageSize, memory.Write|memory.Exec, true) || !s.Put32(0, 0xd2800140) {
		t.Fatal("map shared page")
	}
	if n := e.Run(&arm64.CPU{}, s); n != 0 || e.pageCount != 0 {
		t.Fatal(n, e.pageCount)
	}
}

func TestRecycleAfterMissingCode(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	e := sharedEngine(t, &cache)
	if n := e.Run(&arm64.CPU{PC: pageSize - 4}, memory.New(1)); n != 0 {
		t.Fatal(n)
	}
	e.Close()
	checkProgram(t, sharedEngine(t, &cache), mappedProgram(t, 0xd2800140), 10, 2)
}

func TestRecycledDispatchUsesNewData(t *testing.T) {
	var cache Cache
	t.Cleanup(cache.Close)
	for i, compiled := range []uint64{1, 0, 0} {
		s := mappedProgram(t, 0xf9400020) // LDR X0, [X1]
		value := uint64(100 + i)
		if !s.Map(0, pageSize, memory.Read|memory.Write, false) || !s.Put64(0, value) {
			t.Fatal("map data")
		}
		e := sharedEngine(t, &cache)
		c := arm64.CPU{PC: pageSize}
		if n := e.Run(&c, s); n != 1 || c.X[0] != value || e.compiled != compiled {
			t.Fatalf("exec %d n=%d x0=%d compiled=%d", i, n, c.X[0], e.compiled)
		}
		e.Close()
	}
}

func TestSameEngineRollover(t *testing.T) {
	e := newEngine(t)
	s := mappedProgram(t, 0xd2800140)
	if !s.Put32(0, 0xd2800180) || !s.Put32(4, 0xd4000001) {
		t.Fatal("write program")
	}
	checkProgram(t, e, s, 10, 2)
	e.used = len(e.arena)
	var c arm64.CPU
	if n := e.Run(&c, s); n != 1 || c.X[0] != 12 {
		t.Fatal(n, c.X[0])
	}
	checkProgram(t, e, s, 10, 5)
}

func TestColdBranch(t *testing.T) {
	e := newEngine(t)
	s := mappedProgram(t, 0xd2800140)
	e.used, e.threshold = eagerBytes, 2
	c := arm64.CPU{PC: pageSize - 4}
	if e.Run(&c, s) != 0 || len(e.ColdCode()) != 4 {
		t.Fatal("cold entry crossed a page")
	}
	if e.ColdBranch(pageSize) != nil || e.ColdBranch(1) != nil {
		t.Fatal("accepted another page or an unaligned target")
	}
	if len(e.ColdBranch(0)) != 4*maxInstructions || len(e.ColdBranch(c.PC)) != 4 || e.ColdBranch(c.PC) != nil {
		t.Fatal("cold branch did not honor the promotion threshold")
	}
	if e.Run(&c, s) != 1 || c.PC != pageSize || e.coldPC != c.PC || e.ColdCode() == nil {
		t.Fatal("native exit did not hand the next page to the interpreter")
	}
	if e.ColdBranch(0) == nil {
		t.Fatal("failed to reuse a validated cold page")
	}
	if e.RunBudget(&c, s, 0) != 0 || e.ColdCode() != nil {
		t.Fatal("retained cold instructions without a run")
	}
	if e.Run(&c, s) != 0 || e.ColdCode() == nil {
		t.Fatal("missing cold page")
	}
	e.Invalidate()
	if e.ColdCode() != nil {
		t.Fatal("retained stale code")
	}
}

func TestRunBudget(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0x14000000}}
	var c arm64.CPU
	for _, budget := range []int{1, maxInstructions, 512, maxRun, maxRun * 2} {
		before, _, _ := e.Stats()
		n := e.RunBudget(&c, m, budget)
		after, _, _ := e.Stats()
		if n < 1 || n > min(budget, maxRun) || n <= min(budget, maxRun)-maxInstructions || after-before != uint64(n) || c.PC != 0 {
			t.Fatalf("budget=%d n=%d blocks=%d pc=%#x", budget, n, after-before, c.PC)
		}
	}
}
