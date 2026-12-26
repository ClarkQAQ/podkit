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

func TestProtectionAcrossHole(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	for _, flags := range []uint64{0x20, 0x23} {
		checkCall(t, p, -22, 222, 0, n, 3, flags)
	}
	a := uint64(p.mmap(0, 3*n, 3, 0x22, 0, 0))
	checkCall(t, p, 0, 226, a, 0, 1<<31)
	checkCall(t, p, -22, 233, a, 0, 0x7fff)
	checkCall(t, p, -22, 233, a, n, 9)
	checkCall(t, p, 0, 215, a+n, n)
	checkCall(t, p, -12, 233, a, 3*n, 0)
	checkCall(t, p, -12, 462, a, 3*n)
	checkCall(t, p, -12, 226, a, 3*n, 1)
	if p.Put64(a, 1) || !p.Put64(a+2*n, 1) {
		t.Fatal("mprotect must apply changes only before the gap")
	}
	checkCall(t, p, 0, 226, a, n, 3)
}

func TestMremapRetainedPages(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	a := uint64(p.mmap(0, 4*n, 3, 0x22, 0, 0))
	p.Put64(a, 17)
	for _, args := range [][5]uint64{
		{a, n, n, 8, 0}, {a, n, n, 2, a + n}, {a, n, n, 4, 0},
		{a, n, n, 3, a + n + 1}, {a, n, 2 * n, 7, a + n}, {a, 0, n, 3, a + n},
	} {
		checkCall(t, p, -22, 216, args[:]...)
	}
	checkCall(t, p, int64(a+n), 216, a, n, n, 7, a+n)
	if p.Uint64(a+n) != 17 || p.Uint64(a) != 0 || !p.Put64(a, 22) || p.Uint64(a+n) != 17 {
		t.Fatal("retained private mapping must fault back in independently")
	}
	s := uint64(p.mmap(0, 3*n, 3, 0x21, 0, 0))
	checkCall(t, p, int64(s+n), 216, s, 0, n, 3, s+n)
	checkCall(t, p, int64(s+2*n), 216, s, n, n, 7, s+2*n)
	if !p.Put64(s, 23) || p.Uint64(s+n) != 23 || p.Uint64(s+2*n) != 23 {
		t.Fatal("shared remaps must reference the same page")
	}
}

func TestMemfdWriteSeals(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	checkCall(t, p, 0, 279, 0x1000, 2)
	checkCall(t, p, 0, 46, 0, n)
	checkCall(t, p, 0x6000, 222, 0x6000, n, 1, 1, 0)
	checkCall(t, p, -16, 25, 0, 1033, sealWrite)
	checkCall(t, p, 0, 25, 0, 1033, sealFutureWrite)
	checkCall(t, p, -1, 64, 0, 0x1000, 1)
	checkCall(t, p, -1, 222, 0, n, 3, 1, 0)
	checkCall(t, p, 0, 226, 0x6000, n, 3)
	if !p.Put64(0x6000, 42) {
		t.Fatal("existing mapping lost write permission")
	}
	checkCall(t, p, 0x7000, 222, 0x7000, n, 1, 1, 0)
	checkCall(t, p, -13, 226, 0x7000, n, 3)
	checkCall(t, p, 0x8000, 216, 0x7000, n, n, 3, 0x8000)
	checkCall(t, p, -13, 226, 0x8000, n, 3)
	child := &task{Kernel: p.Kernel, Space: p.Fork(), taskState: taskState{ID: 2, Group: 2}}
	p.tasks[2] = child
	defer child.Release()
	checkCall(t, p, 0, 215, 0x6000, n)
	checkCall(t, p, -16, 25, 0, 1033, sealWrite)
	child.Unmap(0x6000, n)
	checkCall(t, p, 0, 25, 0, 1033, sealWrite)
	checkCall(t, p, sealWrites, 25, 0, 1034)
	checkCall(t, p, 0x8000, 222, 0x8000, n, 1, 0x32, 0)
	checkCall(t, p, 0, 226, 0x8000, n, 3)
	if child.Uint64(0x8000) != 42 || p.Uint64(0x8000) != 0 {
		t.Fatal("replacement changed inherited backing")
	}
}

func TestMemfdExecSeals(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -22, 279, 0x1000, 0x18)
	checkCall(t, p, 0, 279, 0x1000, 0x08)
	checkCall(t, p, sealExec, 25, 0, 1034)
	checkCall(t, p, -1, 52, 0, 0700)
	checkCall(t, p, 0, 52, 0, 0600)
	checkCall(t, p, 1, 279, 0x1000, 0x12)
	checkCall(t, p, 0, 25, 1, 1033, sealExec)
	checkCall(t, p, sealExec|sealWrites|sealGrow|sealShrink, 25, 1, 1034)
}

func TestMemoryHomeNode(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	a := uint64(p.mmap(0, 3*n, 3, 0x22, 0, 0))
	p.Unmap(a+n, n)
	checkCall(t, p, 0, 450, a, 0, 0, 0)
	checkCall(t, p, -2, 450, a+n, n, 0, 0)
	p.Put64(0x1000, 1)
	checkCall(t, p, 0, 235, a, n, 2, 0x1000, 64)
	checkCall(t, p, 0, 450, a, 3*n, 0, 0)
	checkCall(t, p, 0, 235, a+2*n, n, 1, 0x1000, 64)
	checkCall(t, p, -95, 450, a, 3*n, 0, 0)
}
