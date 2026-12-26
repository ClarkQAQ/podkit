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
