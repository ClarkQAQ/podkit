package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestMembarrierRegistration(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 1023, 283, 0)
	checkCall(t, p, -22, 283, 0, 1)
	checkCall(t, p, -22, 283, 3)
	checkCall(t, p, 0, 283, 512)
	for _, cmd := range []uint64{8, 32, 128} {
		checkCall(t, p, -1, 283, cmd)
		checkCall(t, p, 0, 283, cmd<<1)
		checkCall(t, p, 0, 283, cmd)
	}
	checkCall(t, p, 0, 283, 128, 1, 0)
	checkCall(t, p, -22, 283, 128, 2)
	checkCall(t, p, 0, 283, 4)
	checkCall(t, p, 340, 283, 512)
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, 340, 283, 512)
}

func TestMsyncValidation(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	addr := uint64(p.mmap(0, 2*n, 3, 0x21, 0, 0))
	checkCall(t, p, 0, 227, addr, 0, 0)
	checkCall(t, p, -22, 227, addr+1, 0, 0)
	checkCall(t, p, -22, 227, addr, n, 5)
	checkCall(t, p, -22, 227, addr, n, 8)
	checkCall(t, p, 0, 228, addr+1, 1)
	checkCall(t, p, -16, 227, addr, 1, 6)
	checkCall(t, p, 0, 227, addr, 1, 4)
	checkCall(t, p, 0, 229, addr, n)
	checkCall(t, p, 0, 215, addr+n, n)
	checkCall(t, p, -12, 227, addr, n+1, 4)
	checkCall(t, p, 0, 227, addr, n, 2)
}

func TestSharedAnonymousOffsets(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	a := uint64(p.mmap(0, 3*n, 3, 0x21, 0, 0))
	b := uint64(p.mmap(0, n, 3, 0x21, 0, 0))
	if !p.Put64(a, 10) || !p.Put64(a+n, 20) {
		t.Fatal("initial writes")
	}
	checkCall(t, p, 0, 234, a, n, 0, 1, 0)
	if !p.Put64(a, 30) || p.Uint64(a+n) != 30 {
		t.Fatal("remap lost shared backing")
	}
	checkCall(t, p, 0, 215, a+n, n)
	checkCall(t, p, int64(a+n), 222, a+n, n, 3, 0x31)
	checkCall(t, p, -22, 234, a, 2*n, 0, 0, 0)
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, 0, 234, a+2*n, n, 0, 0, 0)
	if q.Uint64(a+2*n) != 10 || q.Uint64(a) != 30 || q.Uint64(a+n) != 0 {
		t.Fatal("orphaned offsets lost across restore")
	}
	checkCall(t, q, 0, 234, a+2*n, n, 0, 1, 0)
	if !q.Put64(a, 42) || q.Uint64(a+2*n) != 42 || q.Uint64(b) != 0 {
		t.Fatal("unexpected mapping alias")
	}
}

func TestFileValidationOrder(t *testing.T) {
	p := notificationTask(t)
	const bad = ^uint64(0)
	checkCall(t, p, -9, 267, bad)
	checkCall(t, p, -14, 265, bad, 0)
	checkCall(t, p, -22, 278, 0, 1, 8)
	checkCall(t, p, -22, 278, 0, 0, 6)
	checkCall(t, p, 0, 278, 0, 0, 5)
	checkCall(t, p, -22, 291, bad, 0, 0, 1<<31, 0)
	checkCall(t, p, -22, 281, bad, 0, 0, 0, 1<<31)
	p.Write(0x1000, []byte{0})
	checkCall(t, p, -9, 281, bad, 0x1000, 0, 0, 0x1000)
	p.Write(0x1000, []byte("/tmp/file-validation\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, p, -22, 223, 0, 0, bad, 0)
	checkCall(t, p, -22, 223, 0, 0, 0, 6)
	checkCall(t, p, 0, 223, 0, 0, 0, 3)
	for _, nr := range []uint64{286, 287} {
		checkCall(t, p, -9, nr, bad, 0, 1, 0, 0, 1<<31)
		checkCall(t, p, -14, nr, 0, 0, 1, 0, 0, 1<<31)
		checkCall(t, p, -95, nr, 0, 0x1100, 1, 0, 0, 1<<31)
	}
}

func TestExecveatUnlinkedHandle(t *testing.T) {
	p := notificationTask(t)
	image := staticELF(t, []uint32{0xd2800000, 0xd2800ba8, 0xd4000001})
	if err := p.FS.WriteFile("/tmp/bin", image, 0755); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1000, []byte("/tmp/bin\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x200000)
	checkCall(t, p, 0, 35, atCWD, 0x1000)
	if err := p.FS.WriteFile("/tmp/bin", []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, resume, 281, 0, 0x1200, 0, 0, 0x1000)
}
