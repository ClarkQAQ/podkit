package jitx86

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func testProfile(t *testing.T) (string, *memory.Space) {
	t.Helper()
	dir := t.TempDir()
	m := memory.New(1)
	t.Cleanup(m.Release)
	// MOV eax, 7; SYSCALL at the end of a page.
	if !m.Map(0x1000, 4096, memory.Read|memory.Exec, false) ||
		!m.Load(0x1ff9, []byte{0xb8, 7, 0, 0, 0, 0x0f, 5}) {
		t.Fatal("map code")
	}
	e := new(Engine)
	defer e.Close()
	c := x86.CPU{RIP: 0x1ff9}
	runUntilNative(t, e, &c, m, 1)
	e.SaveProfile(dir)
	return dir, m
}

func TestProfileRequiresExecutablePageAndEntry(t *testing.T) {
	dir, m := testProfile(t)
	e := PrepareProfile(dir)()
	if e == nil {
		t.Fatal("missing restored engine")
	}
	defer e.Close()
	if e.Compiled != 1 || e.Blocks != 0 {
		t.Fatalf("prepared %d, ran %d", e.Compiled, e.Blocks)
	}
	check := func(pc uint64, n int) {
		t.Helper()
		c := x86.CPU{RIP: pc}
		if got := e.Run(&c, m, 1); got != n || c.R[0] != uint64(n*7) || c.RIP != pc+uint64(n*5) {
			t.Fatalf("at %#x: ran %d, eax=%d, rip=%#x", pc, got, c.R[0], c.RIP)
		}
	}
	check(0x1ffa, 0)
	check(0x1ff9, 1)
	page := *m.FetchPage(0x1000)
	if !m.MapImage(0x2000, 4096, memory.Read|memory.Exec, page[:]) {
		t.Fatal("map identical data")
	}
	check(0x2ff9, 0)
	if !m.Load(0x1000, []byte{0xcc}) {
		t.Fatal("modify unrelated page byte")
	}
	check(0x1ff9, 0)
	if !m.Load(0x1000, []byte{0}) {
		t.Fatal("restore original page")
	}
	check(0x1ff9, 1)
	if !m.MapImage(0x1000, 4096, memory.Read, page[:]) {
		t.Fatal("map non-executable")
	}
	check(0x1ff9, 0)
	if e.Compiled != 1 || e.Blocks != 2 {
		t.Fatalf("compiled %d, ran %d", e.Compiled, e.Blocks)
	}
}

func TestProfileRejectsMalformedInput(t *testing.T) {
	dir, m := testProfile(t)
	path := profilePath(dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var visits [memory.PageSize]byte
	visits[0xff9] = compileThreshold
	if len(raw) != 8+profileRecord || binary.LittleEndian.Uint64(raw[8:]) != 0x1000 ||
		[memory.PageSize]byte(raw[16:]) != *m.FetchPage(0x1000) ||
		[memory.PageSize]byte(raw[16+memory.PageSize:]) != visits {
		t.Fatal("expected a single guest page and feedback")
	}
	for _, test := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"version", func(b []byte) []byte { b[0]++; return b }},
		{"checksum", func(b []byte) []byte { b[4]++; return b }},
		{"unaligned", func(b []byte) []byte { b[8]++; return b }},
		{"range", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[8:], memory.Limit); return b }},
		{"counter", func(b []byte) []byte { b[len(b)-1] = 255; return b }},
		{"duplicate", func(b []byte) []byte { return append(b, b[8:]...) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := test.change(append([]byte(nil), raw...))
			if test.name != "checksum" {
				binary.LittleEndian.PutUint32(b[4:], crc32.ChecksumIEEE(b[8:]))
			}
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if e := PrepareProfile(dir)(); e != nil {
				e.Close()
				t.Fatal("invalid profile accepted")
			}
		})
	}
}

func TestProfileDeferredEntries(t *testing.T) {
	dir, m := testProfile(t)
	raw, err := os.ReadFile(profilePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	// Preserve the same code at a second base. Loading finishes just as
	// compilation begins, so this page must be handled by normal lookup.
	raw = append(raw, raw[8:]...)
	binary.LittleEndian.PutUint64(raw[8+profileRecord:], 0x2000)
	binary.LittleEndian.PutUint32(raw[4:], crc32.ChecksumIEEE(raw[8:]))
	stop := make(chan struct{})
	close(stop)
	e := rebuildProfile(raw, stop)
	if e == nil {
		t.Fatal("no restored engine")
	}
	defer e.Close()
	if e.Compiled != 1 || e.pages[0x2000].offsets != nil {
		t.Fatal("late page compiled before first use")
	}
	page := m.FetchPage(0x1000)
	if !m.MapImage(0x2000, 4096, memory.Read|memory.Exec, page[:]) {
		t.Fatal("map identical data")
	}
	c := x86.CPU{RIP: 0x2ff9}
	if n := e.Run(&c, m, 1); n != 1 || e.Compiled != 2 || c.R[0] != 7 || c.RIP != 0x2ffe {
		t.Fatalf("ran %d, compiled %d, eax=%d, rip=%#x", n, e.Compiled, c.R[0], c.RIP)
	}
}
