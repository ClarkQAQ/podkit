package memory

import "testing"

func TestMoveAdvice(t *testing.T) {
	s := New(4)
	defer s.Release()
	const a, n, dst = 0x10000, PageSize, 0x20000
	if !s.MapAnonymous(a, 3*n, Read|Write) || !s.SetGuard(a+n, a+2*n, true) {
		t.Fatal("setup")
	}
	s.SetForkAdvice(a, a+3*n, false, true)
	s.Move(a+n, n, dst)
	child := s.Fork()
	defer child.Release()
	if !child.Free(a, 3*n) || !child.Free(dst, n) || s.Put64(dst, 9) {
		t.Fatal("moved guard or fork rule not applied")
	}
	s.Unmap(dst, n)
	if !s.MapAnonymous(dst, n, Read|Write) || !s.Put64(dst, 42) {
		t.Fatal("stale guard")
	}
	child2 := s.Fork()
	defer child2.Release()
	if child2.Uint64(dst) != 42 {
		t.Fatal("stale DONTFORK")
	}
}

func TestSparseForkAdvice(t *testing.T) {
	s := New(1)
	defer s.Release()
	const base = 1 << 36
	if !s.Reserve(base, base) {
		t.Fatal("reserve")
	}
	s.SetForkAdvice(base, 2*base, false, true)
	s.SetForkAdvice(base+PageSize, base+2*PageSize, false, false)
	child := s.Fork()
	defer child.Release()
	if !child.Free(base, PageSize) || child.Free(base+PageSize, PageSize) || !child.Free(base+2*PageSize, base-2*PageSize) {
		t.Fatal("fork range split")
	}
}

func TestGuardRemovalPreservesPermissionsOnFailure(t *testing.T) {
	const a, b = PageSize, 2 * PageSize
	s := New(1)
	defer s.Release()
	s.MaxPages = 1
	if !s.Reserve(a, PageSize) || !s.SetGuard(a, b, true) || !s.Protect(a, PageSize, Read|Write) ||
		!s.MapAnonymous(b, PageSize, Read|Write) {
		t.Fatal("setup")
	}
	if s.SetGuard(a, b, false) || s.Put64(a, 42) {
		t.Fatal("removed a guard without available memory")
	}
	if prot, _, ok := s.Mapping(a); !ok || prot != Read|Write {
		t.Fatal("failed guard removal lost nominal permissions")
	}
	s.Unmap(b, PageSize)
	if !s.SetGuard(a, b, false) || !s.Put64(a, 42) {
		t.Fatal("retry did not restore write access")
	}
}

func TestReplaceGuardedReservation(t *testing.T) {
	s := New(1)
	defer s.Release()
	const a = PageSize
	if !s.Reserve(a, PageSize) || !s.SetGuard(a, a+PageSize, true) || !s.MapAnonymous(a, PageSize, Read|Write) {
		t.Fatal("setup")
	}
	if prot, _, ok := s.Mapping(a); !ok || prot != Read|Write || !s.Put64(a, 42) {
		t.Fatal("replacement inherited a stale guard")
	}
}

func TestGuardedProtectionBudget(t *testing.T) {
	s := New(1)
	defer s.Release()
	s.MaxPages = 1
	const a = PageSize
	if !s.Reserve(a, 2*PageSize) || !s.SetGuard(a, a+PageSize, true) ||
		!s.Protect(a, 2*PageSize, Read|Write) || s.CommittedPages() != 1 || s.Put64(a, 42) || !s.Put64(a+PageSize, 43) {
		t.Fatal("only the unguarded page should be charged and writable")
	}
}
