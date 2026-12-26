package jit

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func recordProgram(t *testing.T, m *memory.Space, target uint64) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cache")
	cache := PrepareCache(dir)()
	defer cache.Close()
	e := sharedEngine(t, &cache)
	defer e.Close()
	c := arm64.CPU{PC: pageSize - 4}
	c.X[30] = target
	if n := e.Run(&c, m); n != 2 || c.PC != pageSize+4 || c.X[0] != 10 || e.compiled != 2 {
		t.Fatalf("initial run retired %d instructions at %#x, x0=%d compiled=%d", n, c.PC, c.X[0], e.compiled)
	}
	return dir
}

func reloadProgram(t *testing.T, dir string) *Cache {
	t.Helper()
	cache := PrepareCache(dir)()
	t.Cleanup(cache.Close)
	if cache.pageCount != 2 || len(cache.profile.blocks) != 2 || cache.used == 0 {
		t.Fatalf("reloaded %d code pages, %d blocks, %d native bytes", cache.pageCount, len(cache.profile.blocks), cache.used)
	}
	return &cache
}

func TestProfileCrossPage(t *testing.T) {
	m := mappedProgram(t, 0xd2800140) // B to the next page, MOV X0, #10
	cache := reloadProgram(t, recordProgram(t, m, 0))
	a, b := cache.pages[0], cache.pages[pageSize]
	if a.offsets[pageSize/4-1] == 0 || b.offsets[0] == 0 || a.offsets[0] != 0 || b.offsets[pageSize/4-1] != 0 || a.offsets == b.offsets {
		t.Fatal("profile restore did not rebuild independent per-page offsets")
	}
	runtime.GC()
	e := sharedEngine(t, cache)
	if len(e.dispatch.pages) != 0 || e.table.valid != [maxCodePages / 64]uint64{} {
		t.Fatal("restored pages were trusted before guest memory was checked")
	}
	const pc = pageSize - 4
	entry := e.lookup(pc, m)
	if entry == 0 {
		t.Fatal("missing branch")
	}
	// Enter native code directly so the Go dispatcher cannot resolve the
	// destination on behalf of a stale or missing native link.
	run := func(limit uint64, want int) {
		t.Helper()
		e.table.limit = limit
		c := arm64.CPU{PC: pc}
		n := invoke(entry, &c, &e.table)
		if n != want || c.PC != pc+uint64(4*want) || c.X[0] != uint64(want-1)*10 {
			t.Fatalf("limit=%d retired=%d pc=%#x x0=%d", limit, n, c.PC, c.X[0])
		}
	}
	run(1, 1)
	if e.lookup(pageSize, m) == 0 || e.compiled != 0 {
		t.Fatal("destination was not reloaded")
	}
	run(1, 2)
	run(0, 1)

	if !m.Protect(pageSize, pageSize, memory.Read) {
		t.Fatal("protect")
	}
	e.Invalidate()
	c := arm64.CPU{PC: pc}
	if n := e.Run(&c, m); n != 1 || c.PC != pageSize || c.X[0] != 0 {
		t.Fatalf("jumped into a non-executable page, retired=%d pc=%#x x0=%d", n, c.PC, c.X[0])
	}
}

func TestProfilePageVersions(t *testing.T) {
	original := mappedProgram(t, 0xd2800140)
	dir := recordProgram(t, original, 0)
	cache := reloadProgram(t, dir)
	e := sharedEngine(t, cache)
	checkProgram(t, e, original, 10, 0)

	// Even an edit outside the translated instructions invalidates the page.
	edited := original.Fork()
	if !edited.Put32(pageSize+16, 0xd503201f) {
		t.Fatal("write unrelated instruction")
	}
	e.Invalidate()
	checkProgram(t, e, edited, 10, 1)
	if !edited.Put32(pageSize, 0xd2800180) {
		t.Fatal("patch MOV")
	}
	e.Invalidate()
	checkProgram(t, e, edited, 12, 2)
	e.Close()
	cache.Close()

	// Save only the last image at this address. The original must still be
	// executable by normal compilation in the receiving VM.
	cache = reloadProgram(t, dir)
	e = sharedEngine(t, cache)
	checkProgram(t, e, edited, 12, 0)
	e.Close()
	e = sharedEngine(t, cache)
	checkProgram(t, e, original, 10, 1)
	e.Invalidate()
	checkProgram(t, e, edited, 12, 1)
}

func TestProfileReturnPrediction(t *testing.T) {
	const pc, target = pageSize - 4, pageSize
	m := mappedProgram(t, 0xd2800140)
	if !m.Put32(pc, 0xd65f03c0) || !m.Put32(target+8, 0xd2800220) || !m.Put32(target+12, 0xd4000001) {
		t.Fatal("write RET and alternate destination")
	}
	cache := reloadProgram(t, recordProgram(t, m, target))
	if cache.profile.targets[0] != target {
		t.Fatalf("recorded RET target %#x", cache.profile.targets[0])
	}
	for range 2 {
		e := sharedEngine(t, cache)
		entry := e.lookup(pc, m)
		if entry == 0 {
			t.Fatal("missing RET")
		}
		run := func(lr, limit uint64, want int) {
			t.Helper()
			e.table.limit = limit
			c := arm64.CPU{PC: pc}
			c.X[30] = lr
			n := invoke(entry, &c, &e.table)
			if n != want || c.PC != lr+uint64(want-1)*4 || c.X[0] != uint64(want-1)*10 || c.X[30] != lr {
				t.Fatalf("lr=%#x limit=%d retired=%d pc=%#x x0=%d", lr, limit, n, c.PC, c.X[0])
			}
		}
		if e.dispatch.pages[target] == nil {
			run(target, 1, 1)
		}
		if e.lookup(target, m) == 0 || e.compiled != 0 {
			t.Fatal("missing restored target")
		}
		run(target, 1, 2)
		run(target, 0, 1)
		run(target+1<<32, 1, 1) // The low 32 bits alone match the prediction.
		c := arm64.CPU{PC: pc}
		c.X[30] = target + 8
		if n := e.RunBudget(&c, m, 2); n != 2 || c.X[0] != 17 || c.PC != target+12 {
			t.Fatalf("mispredicted RET retired=%d pc=%#x x0=%d", n, c.PC, c.X[0])
		}
		e.Close()
	}
}

func TestProfileReturnLoop(t *testing.T) {
	m := mappedProgram(t, 0xd65f03c0) // RET to itself
	dir := t.TempDir()
	for pass := range 2 {
		cache := PrepareCache(dir)()
		t.Cleanup(cache.Close)
		e := sharedEngine(t, &cache)
		c := arm64.CPU{PC: pageSize}
		c.X[30] = c.PC
		for _, budget := range []int{0, 1, 7, 512} {
			before, _, _ := e.Stats()
			n := e.RunBudget(&c, m, budget)
			after, _, _ := e.Stats()
			if n != budget || c.PC != pageSize || after-before != uint64(budget) {
				t.Fatalf("pass=%d budget=%d retired=%d blocks=%d pc=%#x", pass, budget, n, after-before, c.PC)
			}
		}
		if e.compiled != uint64(1-pass) {
			t.Fatalf("pass=%d compiled=%d", pass, e.compiled)
		}
		e.Close()
		cache.Close()
	}
}

func TestProfileRecycledEngine(t *testing.T) {
	const pc = pageSize - 4
	m := mappedProgram(t, 0xf9400020) // LDR X0, [X1]
	if !m.Put32(pc, 0xd65f03c0) {     // RET
		t.Fatal("write RET")
	}
	dir := t.TempDir()
	cache := PrepareCache(dir)()
	t.Cleanup(cache.Close)
	e := sharedEngine(t, &cache)
	cache.eagerLimit, cache.threshold = 0, 1
	if e.lookup(pc, m) != 0 || e.lookup(pageSize, m) != 0 {
		t.Fatal("expected cold entries")
	}
	e.Close()
	run := func(c *Cache, value, compiled uint64) {
		t.Helper()
		s := m.Fork()
		if !s.Map(2*pageSize, pageSize, memory.Read|memory.Write, false) || !s.Put64(2*pageSize, value) {
			t.Fatal("map data")
		}
		e := sharedEngine(t, c)
		defer e.Close()
		e.table.blocks = 1 << 20
		cpu := arm64.CPU{PC: pc}
		cpu.X[30], cpu.X[1] = pageSize, 2*pageSize
		if n := e.Run(&cpu, s); n != 2 || cpu.PC != pageSize+4 || cpu.X[0] != value || e.compiled != compiled {
			t.Fatalf("retired=%d pc=%#x x0=%d compiled=%d", n, cpu.PC, cpu.X[0], e.compiled)
		}
	}
	run(&cache, 11, 2)
	cache.Close()
	reloaded := reloadProgram(t, dir)
	if reloaded.profile.targets[0] != pageSize || reloaded.profile.blocks[1].tier != 2 {
		t.Fatal("lost return feedback or promotion tier")
	}
	run(reloaded, 22, 0)
	run(reloaded, 33, 0)
}

func TestProfileInvalidFile(t *testing.T) {
	m := mappedProgram(t, 0xd2800140)
	dir := recordProgram(t, m, 0)
	raw, err := os.ReadFile(filepath.Join(dir, "amd64.profile"))
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	const pageRecord = 8 + pageSize + pageSize/4
	blocks := 16 + 2*pageRecord
	mutate := func(edit func([]byte)) []byte {
		b := bytes.Clone(raw)
		edit(b)
		le.PutUint32(b[4:], crc32.ChecksumIEEE(b[8:]))
		return b
	}
	badCRC := bytes.Clone(raw)
	badCRC[40] ^= 1
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short header", raw[:15]},
		{"truncated record", raw[:len(raw)-1]},
		{"bad checksum", badCRC},
		{"unknown version", mutate(func(b []byte) { b[0] ^= 1 })},
		{"extra record", mutate(func(b []byte) { le.PutUint32(b[12:], 1) })},
		{"misaligned page", mutate(func(b []byte) { b[16] |= 1 })},
		{"duplicate page", mutate(func(b []byte) { copy(b[16+pageRecord:], b[16:24]) })},
		{"out of range page", mutate(func(b []byte) { le.PutUint64(b[16:], memory.Limit) })},
		{"misaligned PC", mutate(func(b []byte) { b[blocks] |= 1 })},
		{"unmapped PC", mutate(func(b []byte) { le.PutUint64(b[blocks:], 2*pageSize) })},
		{"duplicate PC", mutate(func(b []byte) { copy(b[blocks+recordSize:], b[blocks:blocks+8]) })},
		{"unknown tier", mutate(func(b []byte) { b[blocks+16] = 255 })},
		{"second block fails to compile", mutate(func(b []byte) {
			for pos := 16; pos < blocks; pos += pageRecord {
				if le.Uint64(b[pos:]) == pageSize {
					le.PutUint32(b[pos+8:], 0xd4000001) // SVC
				}
			}
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "amd64.profile"), tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			cache := PrepareCache(dir)()
			t.Cleanup(cache.Close)
			if cache.used != 0 || cache.pageCount != 0 || len(cache.pages) != 0 || len(cache.profile.blocks) != 0 {
				t.Fatal("invalid profile left partial translations")
			}
			e := sharedEngine(t, &cache)
			checkProgram(t, e, m, 10, 2)
			e.Close()
			cache.Close()
			checkProgram(t, sharedEngine(t, reloadProgram(t, dir)), m, 10, 0)
		})
	}
}

func TestProfileInterruptedSave(t *testing.T) {
	m := mappedProgram(t, 0xd2800140)
	dir := t.TempDir()
	source := recordProgram(t, m, 0)
	if err := os.Rename(filepath.Join(source, "amd64.profile"), filepath.Join(dir, ".jit-pending")); err != nil {
		t.Fatal(err)
	}
	cache := PrepareCache(dir)()
	t.Cleanup(cache.Close)
	e := sharedEngine(t, &cache)
	checkProgram(t, e, m, 10, 2)
	e.Close()
	if _, err := os.Stat(filepath.Join(dir, "amd64.profile")); !os.IsNotExist(err) {
		t.Fatalf("profile published before cache close, stat error %v", err)
	}
	cache.Close()
	if err := os.WriteFile(filepath.Join(dir, ".jit-pending"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	checkProgram(t, sharedEngine(t, reloadProgram(t, dir)), m, 10, 0)
}

func TestProfileTranslatedWarmup(t *testing.T) {
	old := appendOnly
	appendOnly = true
	defer func() { appendOnly = old }()
	const pc = pageSize
	m := mappedProgram(t, 0xb4000040) // CBZ X0, +8
	defer m.Release()
	if !m.Put32(pc+4, 0xd2800140) || !m.Put32(pc+8, 0xd4000001) || !m.Put32(pc+12, 0xd2800180) || !m.Put32(pc+16, 0xd4000001) {
		t.Fatal("write MOV, SVC")
	}
	dir := t.TempDir()
	cache := PrepareCache(dir)()
	e := sharedEngine(t, &cache)
	if e.lookup(pc, m) == 0 || e.lookup(pc+4, m) == 0 {
		t.Fatal("compile forward entry")
	}
	page := cache.pages[pc]
	page.visits = new([pageSize / 4]uint8)
	page.visits[3], page.visits[4] = cache.threshold, 7
	e.Close()
	cache.Close()
	loaded := PrepareCache(dir)()
	t.Cleanup(loaded.Close)
	e = sharedEngine(t, &loaded)
	page = loaded.pages[pc]
	if page == nil || page.visits == nil || page.visits[3] != loaded.threshold-loaded.threshold/3 || page.visits[4] != 7 {
		t.Fatal("missing or uncapped profile counters")
	}
	c := arm64.CPU{PC: pc}
	c.X[0] = 1
	if n := e.RunBudget(&c, m, 1); n != 1 || c.PC != pc+4 || c.X[0] != 1 {
		t.Fatalf("forward entry swallowed by prior block: n=%d pc=%x x0=%d", n, c.PC, c.X[0])
	}
	if n := e.Run(&c, m); n != 1 || c.PC != pc+8 || c.X[0] != 10 || e.compiled != 0 {
		t.Fatalf("forward entry: n=%d pc=%x x0=%d compiled=%d", n, c.PC, c.X[0], e.compiled)
	}
	loaded.eagerLimit = 0
	for range loaded.threshold - page.visits[3] {
		if e.lookup(pc+12, m) != 0 || e.cold == nil {
			t.Fatal("promoted without fresh visits")
		}
	}
	if e.lookup(pc+12, m) == 0 || e.compiled != 1 || page.visits == loaded.profile.visits[page] || loaded.profile.visits[page][3] != loaded.threshold {
		t.Fatal("promotion lost feedback for the next rebuild")
	}
}

func TestProfileIndexedHints(t *testing.T) {
	old := appendOnly
	appendOnly = true
	defer func() { appendOnly = old }()
	const pc, data = pageSize, 2 * pageSize
	m := mappedProgram(t, 0x38626820) // LDRB W0,[X1,X2]
	defer m.Release()
	if !m.Map(data, pageSize, memory.Read|memory.Write, false) || !m.Put32(data, 0x2a00) {
		t.Fatal("map data")
	}
	dir := t.TempDir()
	cache := PrepareCache(dir)()
	e := sharedEngine(t, &cache)
	cache.eagerLimit, cache.threshold = 0, 1
	if e.lookup(pc, m) != 0 || e.lookup(pc, m) == 0 {
		t.Fatal("compile promoted load")
	}
	e.Close()
	cache.Close()

	loaded := PrepareCache(dir)()
	t.Cleanup(loaded.Close)
	e = sharedEngine(t, &loaded)
	c := arm64.CPU{PC: pc}
	c.X[1], c.X[2] = data, 1
	if n := e.Run(&c, m); n != 1 || c.X[0] != 42 || !e.table.hintsUsed || e.compiled != 0 {
		t.Fatalf("restored indexed load n=%d x0=%d hints=%v compiled=%d", n, c.X[0], e.table.hintsUsed, e.compiled)
	}
	if !m.Protect(data, pageSize, 0) {
		t.Fatal("protect data")
	}
	e.InvalidateMemory()
	c.PC, c.X[0] = pc, 0
	if n := e.Run(&c, m); n != 0 || c.X[0] != 0 || e.table.hintsUsed {
		t.Fatalf("stale hint n=%d x0=%d", n, c.X[0])
	}
}
