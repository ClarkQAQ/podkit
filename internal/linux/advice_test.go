package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestAdviceSnapshotFork(t *testing.T) {
	p := notificationTask(t)
	const n = memory.PageSize
	a := uint64(p.mmap(0, 5*n, 3, 0x22, 0, 0))
	for i := range uint64(5) {
		p.Put64(a+i*n, 42+i)
	}
	checkCall(t, p, 0, 233, a, 3*n, 10)
	checkCall(t, p, 0, 233, a+n, n, 11)
	checkCall(t, p, 0, 233, a+n, 3*n, 18)
	checkCall(t, p, 0, 233, a+3*n, n, 19)
	checkCall(t, p, 0, 233, a+4*n, n, 102)
	checkCall(t, p, 0, 226, a+4*n, n, memory.Read)
	checkCall(t, p, -14, 233, a+4*n, n, 22)
	p = restoreIPC(t, p).tasks[p.ID]
	q := p.Fork()
	defer q.Release()
	if !q.Free(a, n) || !q.Free(a+2*n, n) || q.PageAt(a+n) == nil || q.Uint64(a+n) != 0 || q.Uint64(a+3*n) != 45 {
		t.Fatal("fork advice after snapshot")
	}
	if !q.Put64(a+n, 9) || p.Uint64(a+n) != 43 {
		t.Fatal("child write leaked")
	}
	r := q.Fork()
	defer r.Release()
	if r.Uint64(a+n) != 0 {
		t.Fatal("lost WIPEONFORK in grandchild")
	}
	var data [8]byte
	if q.Read(a+4*n, data[:]) || p.Read(a+4*n, data[:]) {
		t.Fatal("guard lost after restore")
	}
	checkCall(t, p, 0, 233, a+4*n, n, 103)
	if !p.Read(a+4*n, data[:]) || data != [8]byte{} || p.Put64(a+4*n, 1) || q.Read(a+4*n, data[:]) {
		t.Fatal("guard removal or mprotect leaked")
	}
}
