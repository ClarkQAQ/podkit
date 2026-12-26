package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestMadviseDontNeedFork(t *testing.T) {
	p := socketTask(t, nil)
	const size = memory.PageSize
	addr := uint64(p.mmap(0, 3*size, 3, 0x22, 0, 0))
	if !p.Put64(addr, 1) || !p.Put64(addr+size, 2) || !p.Put64(addr+2*size, 3) {
		t.Fatal("anonymous mapping")
	}
	child := p.Fork()
	defer child.Release()
	if !p.Put64(addr, 42) || p.Pointer(addr, 8, true) == 0 {
		t.Fatal("private copy")
	}
	version, pages := p.Version, p.CommittedPages()
	checkCall(t, p, 0, 233, addr, size+1, 4)
	checkCall(t, p, 0, 232, addr, 3*size, 0x1000)
	if p.Version == version || p.CommittedPages() != pages || p.Uint64(0x1000) != 0x010000 {
		t.Fatal("expected two nonresident pages and invalidated translations")
	}
	if p.PageAt(addr).Dirty || p.PageAt(addr+size).Dirty || child.PageAt(addr+size).PrivateOwners() != 1 {
		t.Fatal("dirty or shared state left behind")
	}
	if p.Uint64(addr) != 0 || p.Uint64(addr+size) != 0 || p.Uint64(addr+2*size) != 3 ||
		!p.Put64(addr+size, 4) || child.Uint64(addr) != 1 || child.Uint64(addr+size) != 2 {
		t.Fatal("zero fill or fork isolation")
	}
}

func TestMadviseSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.Stopped = true
	addr := uint64(p.mmap(0, 2*memory.PageSize, 3, 0x22, 0, 0))
	if !p.Put64(addr, 42) || !p.Put64(0x1000, 17) {
		t.Fatal("write")
	}
	shared := shm.New(p.FS)
	defer shared.Close()
	image, err := p.Snapshot(t.Context(), shared, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReadImage(image, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := socketTask(t, nil).Kernel
	if err := k.Restore(state); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	r := k.tasks[p.ID]
	if !r.PageAt(addr).Dirty || r.Uint64(addr) != 42 || !r.PageAt(addr+memory.PageSize).Anonymous() ||
		r.PageAt(addr+memory.PageSize).Data != nil {
		t.Fatal("page state lost on restore")
	}
	checkCall(t, r, 0, 233, addr, memory.PageSize, 4)
	checkCall(t, r, 0, 233, 0x1000, memory.PageSize, 4)
	if r.Uint64(addr) != 0 || r.PageAt(addr).Dirty || r.Uint64(0x1000) != 17 {
		t.Fatal("incorrect discard after restore")
	}
}

func TestMadviseMappingKinds(t *testing.T) {
	p := socketTask(t, nil)
	const size = memory.PageSize
	if err := p.FS.WriteFile("/tmp/data", []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	fd := p.open("/tmp/data", 0, 0)
	file := uint64(p.mmap(0, size, 3, 2, uint64(fd), 0))
	shared := uint64(p.mmap(0, size, 3, 0x21, 0, 0))
	if !p.MapImage(0x8000, 2*size, 3, make([]byte, size+1)) {
		t.Fatal("image")
	}
	for _, addr := range []uint64{file, shared, 0x8000, 0x9000} {
		if !p.Put64(addr, 42) {
			t.Fatalf("write %#x", addr)
		}
		checkCall(t, p, 0, 233, addr, size, 4)
		if p.Uint64(addr) != 42 {
			t.Fatalf("discarded nonanonymous or shared mapping %#x", addr)
		}
	}
}

func TestMadviseRange(t *testing.T) {
	p := socketTask(t, nil)
	const size = memory.PageSize
	addr := uint64(p.mmap(0, 3*size, 3, 0x22, 0, 0))
	p.Unmap(addr+size, size)
	if !p.Put64(addr, 1) || !p.Put64(addr+2*size, 2) {
		t.Fatal("write around hole")
	}
	checkCall(t, p, -22, 233, addr+1, size, 4)
	checkCall(t, p, -22, 233, addr, ^uint64(0), 4)
	checkCall(t, p, -12, 233, memory.Limit, size, 4)
	checkCall(t, p, 0, 233, addr, 0, 4)
	checkCall(t, p, 0, 233, addr, size, 8)
	if p.Uint64(addr) != 1 {
		t.Fatal("unexpected discard")
	}
	checkCall(t, p, -12, 233, addr, 3*size, 4)
	if p.Uint64(addr) != 0 || p.Uint64(addr+2*size) != 0 || !p.Free(addr+size, size) {
		t.Fatal("discard across unmapped hole")
	}
}

func TestMadviseRemapAndStack(t *testing.T) {
	p := socketTask(t, nil)
	const size = memory.PageSize
	addr := uint64(p.mmap(0, size, 3, 0x22, 0, 0))
	if p.remap(addr, size, 2*size, 0, 0) != int64(addr) || !p.Stack(0x8000, 2*size) {
		t.Fatal("extend mapping or reserve stack")
	}
	if !p.Put64(addr+size, 1) || !p.Put64(0x8000, 2) {
		t.Fatal("write")
	}
	checkCall(t, p, 0, 233, addr, 2*size, 4)
	checkCall(t, p, 0, 233, 0x8000, 2*size, 4)
	if p.Uint64(addr+size) != 0 || p.Uint64(0x8000) != 0 || p.PageAt(0x9000) != nil {
		t.Fatal("discard of remapped pages or lazy stack")
	}
}

func TestMadviseReservationAndCode(t *testing.T) {
	p := socketTask(t, nil)
	const size = memory.PageSize
	addr := uint64(p.mmap(0, 1<<34, 0, 0x22, 0, 0))
	if !p.Protect(addr+size, size, 7) || !p.Put32(addr+size, 0xd503201f) {
		t.Fatal("map instruction")
	}
	id, code, pages := p.CodeIdentity(), p.CodeVersion, p.CommittedPages()
	checkCall(t, p, 0, 233, addr, 1<<34, 4)
	if p.CodeIdentity() == id || p.CodeVersion == code || p.CodePage(addr+size) != nil {
		t.Fatal("stale JIT code")
	}
	if p.CommittedPages() != pages || p.PageAt(addr) != nil || p.Free(addr, size) ||
		p.PageAt(addr+size).Prot != 7 || p.Uint64(addr+size) != 0 {
		t.Fatal("unexpected mapping or protection change")
	}
}
