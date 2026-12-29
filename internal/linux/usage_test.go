package linux

import (
	"errors"
	"syscall"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func residentTask(t *testing.T, pages int64) *task {
	t.Helper()
	k, err := New(t.Context(), vfs.New(), Options{ResidentMemoryBytes: pages * memory.PageSize})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	p := &task{Kernel: k, Space: memory.New(8), ctx: t.Context(), fds: map[int]*file{}, clo: map[int]bool{}, taskState: taskState{ID: 1, Group: 1, Dir: "/"}}
	k.tasks[1] = p
	p.Admit = k.admitPages
	if !p.MapAnonymous(0x1000, 0x4000, 3) {
		t.Fatal("map")
	}
	return p
}

func TestResidentFork(t *testing.T) {
	p := residentTask(t, 2)
	if !p.Put32(0x1000, 7) {
		t.Fatal("write")
	}
	q := ipcPeer(p)
	if u := p.Usage(); u.MemoryBytes != 4096 {
		t.Fatal(u)
	}
	if !q.Put32(0x1000, 8) || p.Uint64(0x1000) != 7 {
		t.Fatal("copy on write")
	}
	if u := p.Usage(); u.MemoryBytes != 8192 {
		t.Fatal(u)
	}
	if q.Put32(0x2000, 9) || !q.memoryFailure() || !q.Exited || p.Exited {
		t.Fatal("out of memory must affect only the requesting task")
	}
	if !p.Put32(0x3000, 8) {
		t.Fatal("failed to reuse charge after exit")
	}
}

func TestResidentSharedMappings(t *testing.T) {
	p := residentTask(t, 2)
	checkCall(t, p, 1, 194, 42, 4097, 01600)
	checkCall(t, p, 0x6000, 196, 1, 0x6000, 0)
	checkCall(t, p, 0xa000, 196, 1, 0xa000, 0)
	if u := p.Usage(); u.MemoryBytes != 8192 || !p.Put32(0x6000, 1) || p.Uint64(0xa000) != 1 {
		t.Fatal(u)
	}
	checkCall(t, p, 0, 197, 0x6000)
	checkCall(t, p, 0, 197, 0xa000)
	if p.Put32(0x1000, 42) {
		t.Fatal("unattached segment was not charged")
	}
	checkCall(t, p, 0, 195, 1, 0)
	if !p.Put32(0x1000, 42) {
		t.Fatal("removed segment still charged")
	}
}

func TestResidentForkAdmission(t *testing.T) {
	p := residentTask(t, 1)
	if !p.Put32(0x1000, 7) {
		t.Fatal("initial write")
	}
	q := ipcPeer(p)
	if q.Put32(0x1000, 8) || !q.MemoryFault || p.Uint64(0x1000) != 7 || q.Uint64(0x1000) != 7 {
		t.Fatal("failed copy-on-write must preserve the shared page")
	}
	if !q.memoryFailure() || p.Exited || !p.Put32(0x1000, 9) {
		t.Fatal("surviving page was charged twice")
	}
}

func TestMoveMappedSource(t *testing.T) {
	p := residentTask(t, 4)
	if err := p.FS.WriteFile("/src", []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	node, err := p.FS.Open("/src", 2, 0600)
	if err != nil {
		t.Fatal(err)
	}
	p.fds[3] = &file{node: node, flags: 2, refs: 1}
	if r := p.mmap(0x6000, 4096, 3, 1, 3, 0); r != 0x6000 {
		t.Fatalf("map returned %d", r)
	}
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	delete(p.fds, 3)
	if err := p.CheckMoveSource("/src"); !errors.Is(err, syscall.EBUSY) {
		t.Fatalf("shared writable mapping: %v", err)
	}
	if !p.Protect(0x6000, 4096, 1) {
		t.Fatal("protect")
	}
	if err := p.CheckMoveSource("/src"); err != nil {
		t.Fatal(err)
	}
	if !p.Protect(0x6000, 4096, 3) {
		t.Fatal("protect")
	}
	p.Unmap(0x6000, 4096)
	if err := p.CheckMoveSource("/src"); err != nil {
		t.Fatal(err)
	}
}
