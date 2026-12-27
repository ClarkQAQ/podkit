package jitx86

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestPageCachePressure(t *testing.T) {
	const pages = pageLimit
	m := memory.New(16)
	defer m.Release()
	var code [memory.PageSize]byte
	copy(code[:], []byte{0xb8, 42, 0, 0, 0, 0x0f, 5}) // MOV eax, 42; SYSCALL
	for i := range 2 * pages {
		if !m.MapImage(uint64(i*memory.PageSize), memory.PageSize, memory.Read|memory.Exec, code[:]) {
			t.Fatal("map code")
		}
	}
	e := new(Engine)
	defer e.Close()
	run := func(i int) int {
		c := x86.CPU{RIP: uint64(i * memory.PageSize)}
		n := e.Run(&c, m, 1)
		if n != 0 && (n != 1 || c.R[0] != 42 || c.RIP != uint64(i*memory.PageSize+5)) {
			t.Fatalf("incorrect translation at page %d", i)
		}
		return n
	}
	for range compileThreshold - 1 {
		for i := range pages {
			if run(i) != 0 {
				t.Fatal("compiled before the threshold")
			}
		}
	}
	if run(0) != 1 || run(1) != 1 {
		t.Fatal("filling the cache lost all visit counts")
	}
	for i := pages; i < 2*pages; i++ {
		run(i)
	}
	if !m.Protect(pages*memory.PageSize, memory.PageSize, memory.Read) {
		t.Fatal("change code identity")
	}
	if e.pageCount > pages || run(0) != 1 || run(1) != 1 || e.Compiled != 2 {
		t.Fatalf("cold pages displaced active blocks: pages=%d compiled=%d", e.pageCount, e.Compiled)
	}
	if !m.Protect(0, memory.PageSize, memory.Read) || run(0) != 0 {
		t.Fatal("retired code remained executable")
	}
	e.Close()
	if run(1) != 0 || e.pageCount != 1 {
		t.Fatal("reused a retired arena")
	}
}

func TestPageVersionEviction(t *testing.T) {
	m := memory.New(1)
	defer m.Release()
	if !m.Map(0, memory.PageSize, memory.Read|memory.Write|memory.Exec, false) ||
		!m.Load(0, []byte{0xb8, 0, 0, 0, 0, 0x0f, 5}) {
		t.Fatal("map code")
	}
	e := new(Engine)
	defer e.Close()
	for i := range pageLimit + 2 {
		if !m.Put32(1, uint32(i)) || e.Run(&x86.CPU{}, m, 1) != 0 {
			t.Fatalf("inherited another version's visits at %d", i)
		}
	}
	var c x86.CPU
	if runUntilNative(t, e, &c, m, 1) != 1 || c.R[0] != pageLimit+1 || e.pageCount != pageLimit {
		t.Fatal("code version mismatch after eviction")
	}
}
