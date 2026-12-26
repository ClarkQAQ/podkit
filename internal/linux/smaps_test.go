package linux

import (
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestSmapsPrivateFork(t *testing.T) {
	p := socketTask(t, nil)
	if !p.Protect(0x1000, 3*memory.PageSize, memory.Read) ||
		!p.Protect(0x2000, memory.PageSize, memory.Read|memory.Write) ||
		!p.Put64(0x2000, 0) {
		t.Fatal("private mapping")
	}
	child := &task{Kernel: p.Kernel, Space: p.Fork()}
	defer child.Release()
	const target = "00002000-00003000 rw-p 00000000 00:00 0\n"
	check := func(task *task, expected string) {
		t.Helper()
		fd := task.open("/proc/self/smaps", 0, 0)
		if fd < 0 {
			t.Fatal(fd)
		}
		b := string(task.fds[int(fd)].data)
		task.closefd(int(fd))
		if !strings.Contains(b, target+"Size: 4 kB\nRss: 4 kB\n"+expected) {
			t.Fatalf("expected %q at 0x2000, got\n%s", expected, b)
		}
	}
	child.fds = map[int]*file{}
	child.clo = map[int]bool{}
	const shared = "Pss: 2 kB\nShared_Clean: 0 kB\nShared_Dirty: 4 kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: 0 kB\n"
	const private = "Pss: 4 kB\nShared_Clean: 0 kB\nShared_Dirty: 0 kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: 4 kB\n"
	check(p, shared)
	check(child, shared)
	if child.Pointer(0x2000, 8, true) == 0 {
		t.Fatal("writable JIT translation")
	}
	check(child, private)
	check(p, private)
}

func TestSmapsResidencyAndAliases(t *testing.T) {
	p := socketTask(t, nil)
	if !p.MapImage(0x1000, memory.PageSize, memory.Read|memory.Write, make([]byte, memory.PageSize)) ||
		!p.Map(0x5000, memory.PageSize, memory.Read|memory.Write, true) ||
		!p.Stack(0x8000, 2*memory.PageSize) || !p.Reserve(0x10000, 1<<32) {
		t.Fatal("mappings")
	}
	p.Uint64(0x3000)
	if !p.Put64(0x5000, 42) {
		t.Fatal("shared write")
	}
	child := &task{Kernel: p.Kernel, Space: p.Fork()}
	defer child.Release()
	p.tasks[2] = child
	p.tasks[3] = &task{Space: p.Space}
	defer clear(p.tasks)
	maps := string(p.virtual("/proc/self/maps"))
	smaps := string(p.virtual("/proc/self/smaps"))
	for header, details := range map[string]string{
		"00001000-00005000 rw-p":  "Size: 16 kB\nRss: 8 kB\nPss: 4 kB\nShared_Clean: 8 kB\nShared_Dirty: 0 kB\n",
		"00005000-00006000 rw-s":  "Size: 4 kB\nRss: 4 kB\nPss: 2 kB\nShared_Clean: 0 kB\nShared_Dirty: 4 kB\n",
		"00008000-0000a000 rw-p":  "Size: 8 kB\nRss: 0 kB\nPss: 0 kB\n",
		"00010000-100010000 ---p": "Size: 4194304 kB\nRss: 0 kB\nPss: 0 kB\n",
	} {
		line := header + " 00000000 00:00 0\n"
		if !strings.Contains(maps, line) || !strings.Contains(smaps, line+details) {
			t.Fatalf("missing mapping %q in\n%s\n%s", header, maps, smaps)
		}
	}
	if p.PageAt(0x8000) != nil || p.PageAt(0x2000).Data != nil {
		t.Fatal("reading smaps faulted in untouched pages")
	}
	if !child.Put64(0x1000, 7) || p.Uint64(0x1000) != 0 {
		t.Fatal("borrowed mapping was not copied")
	}
	if got := string(child.virtual("/proc/self/smaps")); !strings.Contains(got, "Pss: 6 kB\nShared_Clean: 4 kB\nShared_Dirty: 0 kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: 4 kB\n") {
		t.Fatal(got)
	}
}
