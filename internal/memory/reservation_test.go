package memory

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

func TestRepeatedReserveProtection(t *testing.T) {
	s := New(1)
	defer s.Release()
	const base, size = 1 << 30, 4 << 30
	if !s.Reserve(base, size) || !s.Protect(base+PageSize, PageSize, 0) ||
		!s.ProtectPrefix(base, size, 0, -1) || s.CommittedPages() != 0 || len(s.Pages) != 0 {
		t.Fatalf("repeated PROT_NONE consumed %d pages", s.CommittedPages())
	}
	if prot, shared, ok := s.Mapping(base + size - 1); !ok || prot != 0 || shared {
		t.Fatal("missing private PROT_NONE mapping")
	}
	if _, _, ok := s.Mapping(base + size); ok {
		t.Fatal("reservation extends beyond its final byte")
	}
	if !s.ProtectPrefix(base, PageSize, 0, 2) || s.ProtectionKeys[base] != 2 ||
		!s.Protect(base, PageSize, Read|Write) || s.CommittedPages() != 1 || s.ProtectionKeys[base] != 2 {
		t.Fatal("changing permissions lost the protection key or mischarged the page")
	}
	if s.Protect(base, size, Read) || !s.Put64(base, 42) {
		t.Fatal("failed protection must preserve earlier permissions")
	}
}

func BenchmarkSparseFaults(b *testing.B) {
	for _, count := range []int{1024, 4096, 16384} {
		for _, pattern := range []string{"linear", "stride", "random"} {
			b.Run(fmt.Sprintf("%s/%d", pattern, count), func(b *testing.B) {
				pages := make([]uint64, count)
				for i := range pages {
					pages[i] = uint64(i) * PageSize
					if pattern != "linear" {
						pages[i] *= 2
					}
				}
				if pattern == "random" {
					rand.New(rand.NewPCG(1, 2)).Shuffle(count, func(i, j int) {
						pages[i], pages[j] = pages[j], pages[i]
					})
				}
				s := New(128)
				defer s.Release()
				size := uint64(2 * count * PageSize)
				if !s.MapNoReserve(0, size, Read|Write) {
					b.Fatal("map")
				}
				for b.Loop() {
					for _, addr := range pages {
						if !s.Put64(addr, 42) {
							b.Fatal("fault")
						}
					}
					if !s.Discard(0, size) || s.CommittedPages() != 0 {
						b.Fatal("discard")
					}
				}
			})
		}
	}
}

func TestRestoredReservations(t *testing.T) {
	const p = PageSize
	s := New(1)
	defer s.Release()
	s.RestoreReservations([]Reservation{
		{Start: 10 * p, End: 15 * p, Prot: Read | Write},
		{Start: 6 * p, End: 10 * p, Prot: Read | Write, NoReserve: true},
		{Start: p, End: 6 * p, Prot: Read | Write},
	})
	if s.CommittedPages() != 10 || !s.Put64(3*p, 12) || !s.Put64(8*p, 99) ||
		s.CommittedPages() != 11 || s.Free(12*p, p) {
		t.Fatal("reservation order or accounting after restore")
	}
	child := s.Fork()
	defer child.Release()
	child.Unmap(2*p, 11*p)
	if child.CommittedPages() != 3 || !child.Free(2*p, 11*p) || !child.Put64(14*p, 1) ||
		!child.Put64(p, 2) || child.CommittedPages() != 3 || s.CommittedPages() != 11 {
		t.Fatal("releasing partial and complete reservations changed the wrong budget")
	}
	child.ReapPrivate()
	if child.CommittedPages() != 0 {
		t.Fatal("reaped reservations still charged")
	}
}

func TestSparseDiscardAndMove(t *testing.T) {
	const base, dst, size, p = 1 << 30, 1 << 20, 256 * PageSize, PageSize
	s := New(1)
	defer s.Release()
	if !s.MapNoReserve(base, size, Read|Write) || !s.MapNoReserve(dst, size, Read|Write) {
		t.Fatal("map sparse regions")
	}
	for _, i := range rand.New(rand.NewPCG(1, 2)).Perm(128) {
		if !s.Put64(base+uint64(2*i*p), 42) {
			t.Fatal("fault")
		}
	}
	if !s.Discard(base, size) || len(s.Reserved) != 2 || s.CommittedPages() != 0 {
		t.Fatal("sparse holes did not coalesce")
	}
	if !s.Put64(base+2*p, 42) || !s.Protect(base+3*p, p, Read) {
		t.Fatal("repopulate")
	}
	s.Move(base, size, dst)
	s.Unmap(base, size)
	if s.Uint64(dst+2*p) != 42 || s.Uint64(dst+3*p) != 0 || s.Put64(dst+3*p, 1) ||
		!s.Put64(dst+4*p, 1) ||
		s.Free(dst, p) || !s.Free(base, size) || s.CommittedPages() != 3 {
		t.Fatal("moving sparse ranges lost data, permissions or charges")
	}
}

func TestSparseFaultsKeepMapping(t *testing.T) {
	const base, count, p = 1 << 30, 2048, PageSize
	s := New(4)
	defer s.Release()
	if !s.MapNoReserve(base, count*p, Read|Write) {
		t.Fatal("map")
	}
	for _, i := range rand.New(rand.NewPCG(1, 2)).Perm(count / 2) {
		if !s.Put64(base+uint64(2*i*p), uint64(i+1)) {
			t.Fatal("fault", i)
		}
	}
	if len(s.Reserved) != 1 || s.Put64(base+p, 1) || s.CommittedPages() != count/2 {
		t.Fatalf("%d reservation fragments, %d committed pages", len(s.Reserved), s.CommittedPages())
	}
	child := s.Fork()
	defer child.Release()
	if !child.Protect(base+p, 5*p, Read) || child.Put64(base+2*p, 4) || !s.Put64(base+2*p, 5) {
		t.Fatal("changing protection on a sparse range affected the wrong pages")
	}
	if child.Uint64(base+2*p) != 2 || !child.Discard(base, 6*p) || child.CommittedPages() != count/2-3 ||
		child.Put64(base+p, 4) || child.Put64(base+2*p, 4) || !child.Put64(base, 6) {
		t.Fatal("discard lost permissions or charged the wrong pages")
	}
	child.Unmap(base+2*p, p)
	if child.Discard(base, 6*p) || !child.Free(base+2*p, p) || !child.MapAnonymous(base+2*p, p, Read|Write) ||
		!child.Discard(base, 6*p) || child.NoReserve(base+2*p) || child.PageAt(base+2*p) == nil {
		t.Fatal("failed to distinguish sparse, unmapped and replaced pages")
	}
}

func TestSparsePageReplacement(t *testing.T) {
	s := New(1)
	defer s.Release()
	if !s.Stack(0, 3*PageSize) || !s.MapAnonymousPage(PageSize, Read|Write, true) ||
		!s.Put64(PageSize, 7) || s.CommittedPages() != 3 {
		t.Fatal("replacing a committed reservation charged twice")
	}
	if !s.Discard(0, 3*PageSize) || s.CommittedPages() != 2 || !s.NoReserve(PageSize) ||
		!s.Protect(PageSize, PageSize, 0) || s.Put64(PageSize, 1) {
		t.Fatal("standalone sparse page lost its mapping on discard")
	}
}
