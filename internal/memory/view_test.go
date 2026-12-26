package memory

import (
	"bytes"
	"sync"
	"testing"
)

func TestViewRetiresFaultsBeforeChangingPageTable(t *testing.T) {
	s := New(1)
	if !s.Map(0, 2*PageSize, Read|Write, false) || !s.Put64(0, 1) ||
		!s.Stack(2*PageSize, PageSize) || !s.Map(3*PageSize, PageSize, Read|Write|Exec, false) ||
		!s.Put32(3*PageSize, 0xd4000001) {
		t.Fatal("setup")
	}
	child := s.Fork()
	v := s.View()
	version, code := s.Version, s.CodeVersion
	for _, addr := range []uint64{0, PageSize, 2 * PageSize, 3 * PageSize} {
		if v.Pointer(addr, 8, true) != 0 || v.Write(addr, []byte{2}) {
			t.Fatalf("parallel write changed mapping %#x", addr)
		}
	}
	if v.CodeIdentity() == 0 || v.CodeIdentity() != child.CodeIdentity() || v.Pointer(0, 8, false) == 0 {
		t.Fatal("read-only copy unavailable")
	}
	if v.Read(2*PageSize, make([]byte, 1)) || s.PageAt(2*PageSize) != nil || s.PageAt(PageSize).Data != nil ||
		s.Version != version || s.CodeVersion != code || s.Fault != 0 {
		t.Fatal("fault changed the borrowed address space")
	}
	if op, ok := v.Fetch(3 * PageSize); !ok || op != 0xd4000001 || v.FetchPage(0) != nil {
		t.Fatal("instruction fetch")
	}
	if !s.Put64(0, 3) || s.Uint64(0) != 3 || child.Uint64(0) != 1 || s.Version == version {
		t.Fatal("serial COW retry")
	}
}

func TestViewConcurrentStores(t *testing.T) {
	s := New(1)
	if !s.Map(0, PageSize, Read|Write, true) || !s.Put64(0, 0) {
		t.Fatal("map")
	}
	var wg sync.WaitGroup
	for i := range 8 {
		v := s.View()
		wg.Go(func() {
			for j := range 1000 {
				if !v.Write(uint64(i), []byte{byte(j)}) {
					t.Error("write")
					return
				}
			}
		})
	}
	wg.Wait()
	v := s.View()
	var got [8]byte
	if !v.Read(0, got[:]) || !bytes.Equal(got[:], bytes.Repeat([]byte{999 % 256}, 8)) {
		t.Fatalf("lost subword stores: %x", got)
	}
	if v.WriteAtomic(PageSize-1, []byte{1, 2}) || s.PageAt(0).Data[PageSize-1] != 0 {
		t.Fatal("faulting store was partially committed")
	}
}

func TestViewProtectionKeys(t *testing.T) {
	s := New(1)
	if !s.Map(0, 2*PageSize, Read|Write, false) || !s.Put64(PageSize, 12) || !s.ProtectPrefix(PageSize, 1, Read|Write, 2) {
		t.Fatal("mapping")
	}
	allowed, readonly, denied := s.ViewWithRights(0), s.ViewWithRights(2<<4), s.ViewWithRights(1<<4)
	if allowed.Pointer(PageSize, 8, true) == 0 || readonly.Pointer(PageSize, 8, true) != 0 || readonly.Pointer(PageSize, 8, false) == 0 || denied.Pointer(PageSize, 8, false) != 0 {
		t.Fatal("parallel views shared task permissions")
	}
	s.UseKeyRights(2 << 4)
	var payload [16]byte
	payload[0] = 42
	if s.WriteAtomic(PageSize-8, payload[:]) || s.Uint64(PageSize-8) != 0 || s.Uint64(PageSize) != 12 {
		t.Fatal("partial store across denied page")
	}
	s.UseKeyRights(1 << 4)
	if !s.Protect(PageSize, PageSize, Read|Exec) || s.Pointer(PageSize, 1, false) != 0 {
		t.Fatal("mapping rights")
	}
	if b, ok := s.FetchByte(PageSize); !ok || b != 12 {
		t.Fatal("data key disabled instruction fetch")
	}
}
