package linux

import (
	"bytes"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestNoReserveCodeRange(t *testing.T) {
	const start, size, page = 0x40000000, 512 << 20, memory.PageSize
	p := notificationTask(t)
	before := p.CommittedPages()
	checkCall(t, p, start, 222, start, size, 0, 0x4022)
	checkCall(t, p, 0, 226, start+page, size-2*page, 7)
	if p.CommittedPages() != before || p.Put32(start, 1) || p.Put32(start+size-page, 1) {
		t.Fatal("mprotect charged untouched pages or changed adjacent permissions")
	}
	if !bytes.Contains(p.procMaps(false), []byte("40001000-5ffff000 rwxp")) {
		t.Fatal("missing sparse code mapping")
	}
	const code = start + 2*page
	if !p.Put32(code, 0xd503201f) || p.CommittedPages() != before+1 {
		t.Fatal("first write should commit only the code page")
	}
	child := p.Space.Fork()
	defer child.Release()
	if !child.Put32(code, 0) || !child.Put32(code+page, 1) || child.CommittedPages() != before+2 {
		t.Fatal("fork failed to copy code or fault a private page")
	}
	if got, ok := p.Fetch(code); !ok || got != 0xd503201f || p.PageAt(code+page) != nil {
		t.Fatal("child changed parent code or sparse mapping")
	}
	q := restoreIPC(t, p).tasks[p.ID]
	if got, ok := q.Fetch(code); !ok || got != 0xd503201f || q.CommittedPages() != before+1 {
		t.Fatal("snapshot lost code or charged untouched pages")
	}
	q.MaxPages = before + 2
	if !q.Put32(code+page, 1) || q.Put32(code-page, 1) || q.CommittedPages() != q.MaxPages {
		t.Fatal("fault did not enforce the page limit")
	}
	q.Unmap(code, page)
	if !q.Put32(code-page, 1) {
		t.Fatal("unmap did not release the page budget")
	}
}

func TestNoReserveWritable(t *testing.T) {
	const start, size, page = 0x40000000, 512 << 20, memory.PageSize
	p := notificationTask(t)
	before := p.CommittedPages()
	checkCall(t, p, start, 222, start, size, 3, 0x4022)
	checkCall(t, p, 0, 226, start+page, page, 0)
	if p.CommittedPages() != before || p.Put32(start+page, 1) {
		t.Fatal("unexpected commitment or writable PROT_NONE")
	}
	if !p.Put32(start, 1) || !p.Put32(start+size-page, 2) || p.CommittedPages() != before+2 {
		t.Fatal("sparse fragments lost permissions or accounting")
	}
}

func TestNoReserveRemap(t *testing.T) {
	const start, dst, size, page = 1 << 30, 1 << 36, 4 << 30, memory.PageSize
	p := notificationTask(t)
	before := p.CommittedPages()
	p.MaxPages = before + 2
	checkCall(t, p, start, 222, start, size, 3, 0x4022)
	checkCall(t, p, start, 216, start, size, 2*size, 0)
	if p.CommittedPages() != before || !p.Put64(start, 42) || !p.Put64(start+size, 17) {
		t.Fatal("growth committed untouched pages")
	}
	checkCall(t, p, dst, 216, start, 2*size, 3*size, 3, dst)
	if !p.Free(start, 2*size) || p.Uint64(dst) != 42 || p.Uint64(dst+size) != 17 ||
		p.CommittedPages() != before+2 || !p.mappedSpan(dst, dst+3*size) || p.Put64(dst+2*size, 1) {
		t.Fatal("move lost data, changed accounting or overlapped a reservation")
	}
	checkCall(t, p, start, 216, dst, 3*size, 3*size, 7, start)
	if p.PageAt(dst) != nil || p.Free(dst, page) || p.Uint64(start) != 42 || p.Put64(dst, 9) {
		t.Fatal("retained mapping did not return to a sparse range")
	}
	checkCall(t, p, 0, 215, start+size, page)
	if !p.Put64(dst, 9) || p.Uint64(start) != 42 {
		t.Fatal("retained and moved mappings are not independent")
	}
}

func TestNoReserveRemapProtection(t *testing.T) {
	const start, page = 0x40000000, memory.PageSize
	p := notificationTask(t)
	before := p.CommittedPages()
	p.MaxPages = before + 1
	checkCall(t, p, start, 222, start, 4*page, 3, 0x4022)
	checkCall(t, p, 0, 226, start+page, page, 0)
	if !p.Put64(start+2*page, 44) {
		t.Fatal("initial write")
	}
	// The fourth page blocks expansion in place.
	result := p.remap(start, 3*page, 5*page, 1, 0)
	if result < 0 || result == start {
		t.Fatalf("remap returned %d", result)
	}
	dst := uint64(result)
	if p.Uint64(dst+2*page) != 44 || p.Free(start+3*page, page) {
		t.Fatal("move lost data or unmapped the following page")
	}
	checkCall(t, p, 0, 233, dst+2*page, page, 4)
	if p.Put64(dst+page, 1) || !p.Put64(dst+4*page, 1) {
		t.Fatal("move lost a protection boundary or growth permissions")
	}
}

func TestNoReserveDontNeed(t *testing.T) {
	const start, page = 0x40000000, memory.PageSize
	p := notificationTask(t)
	before := p.CommittedPages()
	checkCall(t, p, start, 222, start, 2*page, 3, 0x4022)
	if !p.Put64(start, 42) {
		t.Fatal("initial fault")
	}
	p = restoreIPC(t, p).tasks[p.ID]
	p.MaxPages = before + 1
	child := p.Fork()
	defer child.Release()
	if !p.Put64(start, 99) {
		t.Fatal("private write")
	}
	checkCall(t, p, 0, 233, start, page, 4)
	if p.CommittedPages() != before || !p.Put64(start+page, 17) || child.Uint64(start) != 42 {
		t.Fatal("discard did not return the page budget or changed the child")
	}
	checkCall(t, p, 0, 233, start, 2*page, 4)
	if p.Uint64(start) != 0 || p.CommittedPages() != before+1 || !p.Put64(start, 1) {
		t.Fatal("discarded page was not faulted back in as zero")
	}
}

func TestNoReservePKeyAndGuard(t *testing.T) {
	const start, page = 0x40000000, memory.PageSize
	p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1, Interpret: true}).tasks[1]
	before := p.CommittedPages()
	checkCall(t, p, start, 222, start, 3*page, 3, 0x4022)
	checkCall(t, p, 1, 289, 0, 2) // disable writes through key 1
	checkCall(t, p, 0, 288, start, page, 3, 1)
	checkCall(t, p, 0, 233, start+page, page, 102) // MADV_GUARD_INSTALL
	checkCall(t, p, 0, 226, start, 3*page, 3)
	if p.CommittedPages() != before || p.Put32(start+page, 1) {
		t.Fatal("mprotect committed a sparse page or removed its guard")
	}
	if p.Put32(start, 1) || p.Pointer(start, 1, false) == 0 || !p.Put32(start+2*page, 1) {
		t.Fatal("protection key lost on fault or applied to neighbouring pages")
	}
	checkCall(t, p, 0, 233, start+page, page, 103)
	if !p.Put32(start+page, 1) || p.CommittedPages() != before+3 {
		t.Fatal("guard removal failed to restore sparse mapping")
	}
}
