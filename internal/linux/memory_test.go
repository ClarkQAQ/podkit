package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestMemoryLocks(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	a := uint64(p.mmap(0, 2*n, 3, 0x22, 0, 0))
	checkCall(t, p, -12, 228, a, 3*n)
	checkCall(t, p, 0, 228, a+1, n-1)
	checkCall(t, p, -22, 284, a+n, n, 2)
	checkCall(t, p, 0, 284, a+n, n, 1)
	if !p.Locked[a] || !p.Locked[a+n] || p.PageAt(a).Data == nil || p.PageAt(a+n).Data != nil {
		t.Fatal("lock residency")
	}
	checkCall(t, p, -22, 233, a, n, 4)
	checkCall(t, p, 0, 229, a, n)
	checkCall(t, p, 0, 233, a, n, 4)
	checkCall(t, p, -22, 230, 4)
	checkCall(t, p, 0, 230, 3)
	b := uint64(p.mmap(0, n, 3, 0x22, 0, 0))
	if !p.Locked[b] || p.PageAt(b).Data == nil || !p.Locked[a] {
		t.Fatal("mlockall current and future")
	}
	child := p.Fork()
	defer child.Release()
	if child.LockFuture != 0 || len(child.Locked) != 0 {
		t.Fatal("fork inherited locks")
	}
	checkCall(t, p, 0, 215, b, n)
	if p.Locked[b] {
		t.Fatal("unmapped page still locked")
	}
	checkCall(t, p, 0, 231)
	if p.LockFuture != 0 || len(p.Locked) != 0 {
		t.Fatal("unlock all")
	}
}

func TestMemoryPolicy(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	a := uint64(p.mmap(0, n, 3, 0x22, 0, 0))
	p.Put64(0x1000, 2)
	checkCall(t, p, -22, 237, 2, 0x1000, 64)
	p.Put64(0x1000, 1)
	checkCall(t, p, 0, 237, 3, 0x1000, 64)
	checkCall(t, p, 0, 236, 0x1100, 0x1200, 64)
	if p.Uint64(0x1100) != 3 || p.Uint64(0x1200) != 1 {
		t.Fatal("thread policy")
	}
	checkCall(t, p, 0, 235, a, n, 2, 0x1000, 64)
	checkCall(t, p, 0, 236, 0x1100, 0x1200, 64, a, 2)
	if p.Uint64(0x1100) != 2 || p.Uint64(0x1200) != 1 {
		t.Fatal("mapping policy")
	}
	checkCall(t, p, 0, 450, a, n, 0, 0)
	checkCall(t, p, 0, 238, 0, 64, 0x1000, 0x1000)
	p.Put64(0x1300, a)
	p.Put64(a, 1)
	p.Put32(0x1400, 42)
	checkCall(t, p, 0, 239, 0, 1, 0x1300, 0, 0x1400, 0)
	if p.Uint64(0x1400) != 0 {
		t.Fatal("expected node 0")
	}
	checkCall(t, p, 0, 215, a, n)
	if p.NUMA[a] != 0 {
		t.Fatal("unmapped policy")
	}
}

func TestProcessAdvice(t *testing.T) {
	p := notificationTask(t)
	fd := uint64(p.addfd(&file{pidfd: p.ID}, 0, false))
	const n = memory.PageSize
	a := uint64(p.mmap(0, n, 3, 0x22, 0, 0))
	p.words(0x1000, a, n, a+1, n)
	checkCall(t, p, -9, 440, 99, 0x1000, 1, 3)
	checkCall(t, p, n, 440, fd, 0x1000, 2, 3)
	if p.PageAt(a).Data == nil {
		t.Fatal("did not populate requested page")
	}
	checkCall(t, p, -22, 448, fd, 0)
}

func TestMemorySeals(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	addr := uint64(p.mmap(0, 2*n, 1, 0x22, 0, 0))
	checkCall(t, p, -22, 462, addr+1, n, 0)
	checkCall(t, p, -22, 462, addr, n, 1)
	checkCall(t, p, -12, 462, addr, 3*n, 0)
	checkCall(t, p, -28, 289, 0, 0)
	checkCall(t, p, -22, 290, 1)
	checkCall(t, p, 0, 288, addr, n, 1, 0)
	checkCall(t, p, -22, 288, addr, n, 1, 1)
	checkCall(t, p, 0, 462, addr, n-1, 0)
	checkCall(t, p, 0, 462, addr, n, 0)
	checkCall(t, p, -1, 215, addr, 2*n)
	checkCall(t, p, -1, 216, addr, n, 2*n, 1)
	checkCall(t, p, -1, 222, addr, n, 3, 0x32, 0, 0)
	checkCall(t, p, -1, 226, addr, n, 3)
	checkCall(t, p, -1, 288, addr, n, 3, 0)
	checkCall(t, p, -1, 233, addr, n, 4)
	checkCall(t, p, 0, 215, addr+n, n)
	if len(p.Sealed) != 1 || p.PageAt(addr).Prot != 1 {
		t.Fatal("sealed mapping changed")
	}
}

func TestRemapFilePages(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	data := make([]byte, 2*n)
	data[0], data[n] = 10, 20
	if err := p.FS.WriteFile("/tmp/pages", data, 0600); err != nil {
		t.Fatal(err)
	}
	fd := uint64(p.open("/tmp/pages", 2, 0))
	addr := uint64(p.mmap(0, 2*n, 3, 1, fd, 0))
	checkCall(t, p, 0, 57, fd)
	checkCall(t, p, -22, 234, addr, n, 1, 1, 0)
	checkCall(t, p, 0, 234, addr, n, 0, 1, 0)
	if p.Uint64(addr) != 20 || !p.Put64(addr, 42) || p.Uint64(addr+n) != 42 {
		t.Fatal("remapped page stopped aliasing the file")
	}
}
