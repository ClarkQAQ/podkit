package memory

import "testing"

func TestSecretUserCopyScope(t *testing.T) {
	s := New(1)
	defer s.Release()
	f := NewSecret(new(uint64))
	defer f.Close()
	f.Size = PageSize
	if !s.MapSecret(f, PageSize, PageSize, 0, Read|Write) {
		t.Fatal("secret mapping")
	}
	end := s.BeginUserCopy(PageSize)
	if !s.Put64(PageSize, 42) || s.Uint64(PageSize) != 42 {
		t.Fatal("user copy failed")
	}
	if s.Pointer(PageSize, 8, false) != 0 || s.Load(PageSize, []byte{1}) || s.Populate(PageSize) {
		t.Fatal("user copy allowed direct access")
	}
	child := s.Fork()
	defer child.Release()
	if child.Put64(PageSize, 1) {
		t.Fatal("fork inherited caller's user copy scope")
	}
	end()
	if s.Put64(PageSize, 1) || s.Read(PageSize, make([]byte, 1)) {
		t.Fatal("user copy remained active")
	}
}

func TestMappedPageBudget(t *testing.T) {
	s := New(1)
	s.MaxPages = 2
	if !s.Map(0, PageSize+1, Read|Write, false) || !s.Put64(PageSize, 42) {
		t.Fatal("initial mapping")
	}
	if s.Map(PageSize, 2*PageSize, Write, false) || s.Uint64(PageSize) != 42 || len(s.Pages) != 2 {
		t.Fatal("failed replacement changed an existing mapping")
	}
	if !s.Map(PageSize, PageSize, Read, false) || s.Uint64(PageSize) != 0 {
		t.Fatal("replacement counted as a new mapping")
	}
	s.Unmap(PageSize, PageSize)
	if !s.Map(2*PageSize, PageSize, Read, false) {
		t.Fatal("unmap did not release a page")
	}
}

func TestReservationBudget(t *testing.T) {
	s := New(1)
	s.MaxPages = 2
	if !s.Map(0, PageSize, Read, false) || !s.Reserve(PageSize, 2*PageSize) {
		t.Fatal("initial reservation")
	}
	if s.Protect(0, 3*PageSize, Exec) || len(s.Pages) != 1 || s.Pages[0].Prot != Read || s.CodeVersion != 0 {
		t.Fatal("failed protection change modified earlier pages")
	}
	if !s.Protect(PageSize, PageSize, Exec) || s.Pages[PageSize].Prot != Exec || s.CodeVersion == 0 {
		t.Fatal("reserved page was not made executable")
	}
}

func TestVersions(t *testing.T) {
	s := New(1)
	if !s.Map(0, PageSize, Read|Write, false) {
		t.Fatal("map")
	}
	s.Put64(0, 1)
	p := s.Pointer(0, 8, true)
	version, code := s.Version, s.CodeVersion
	c := s.Fork()
	if p == 0 || s.Version == version || s.CodeVersion != code {
		t.Fatal("fork retained writable translations")
	}
	version = s.Version
	s.Put64(0, 2)
	if c.Uint64(0) != 1 || s.Pointer(0, 8, false) == p || s.Version == version {
		t.Fatal("COW retained pointer")
	}
	// The parent already detached. Keep a second owner for a direct COW write.
	sibling := c.Fork()
	version = c.Version
	if c.Pointer(0, 8, true) == p || c.Version == version || sibling.Uint64(0) != 1 {
		t.Fatal("direct COW write retained pointer")
	}
	version = s.Version
	s.Unmap(0, 64*PageSize)
	if s.Version == version || s.CodeVersion != code {
		t.Fatal("large unmap invalidation")
	}
	s.Map(0, PageSize, Read|Write, false)
	if !s.Protect(0, PageSize, Read|Write|Exec) || s.CodeVersion == code || s.Pointer(0, 4, true) != 0 {
		t.Fatal("executable mapping retained write translations")
	}
	code = s.CodeVersion
	if !s.Put32(0, 0xd503201f) || s.CodeVersion == code {
		t.Fatal("code write not invalidated")
	}
	if op, ok := s.Fetch(0); !ok || op != 0xd503201f || s.CodePage(0) == nil {
		t.Fatal("updated instruction not visible")
	}
}

func TestSharedForkProtection(t *testing.T) {
	s := New(1)
	s.Map(0, PageSize, Read|Write, true)
	c := s.Fork()
	c.Protect(0, PageSize, Read|Exec)
	if !s.Put32(0, 0xd503201f) || c.Put32(0, 42) {
		t.Fatal("mapping permissions leaked across fork")
	}
	if op, ok := c.Fetch(0); !ok || op != 0xd503201f {
		t.Fatal("shared data missing")
	}
	if c.CodePage(0) != nil {
		t.Fatal("cached code from a writable alias")
	}
}

func TestLazyStackFork(t *testing.T) {
	s := New(1)
	const start = 4 * PageSize
	if !s.Stack(start, 6*PageSize) || s.Stack(start, PageSize) || s.Free(start, PageSize) || len(s.Pages) != 0 {
		t.Fatal("stack reservation")
	}
	if s.Pointer(start, 8, true) == 0 || !s.Put64(start, 7) || len(s.Pages) != 1 {
		t.Fatal("direct access did not materialize a single page")
	}
	c := s.Fork()
	if !s.Put64(start, 8) || c.Uint64(start) != 7 {
		t.Fatal("fork lost the initial stack")
	}
	if !c.Put64(start+PageSize-4, 1<<40) || s.Uint64(start+PageSize-4) != 0 {
		t.Fatal("cross-page write was visible to the parent")
	}
	if !s.Protect(start+2*PageSize, PageSize, Read) || s.Put64(start+2*PageSize, 1) || !c.Put64(start+2*PageSize, 1) {
		t.Fatal("protection of untouched pages leaked to the child")
	}
	s.Unmap(start+3*PageSize, PageSize)
	if !s.Free(start+3*PageSize, PageSize) || s.Pointer(start+3*PageSize, 1, false) != 0 || c.Free(start+3*PageSize, PageSize) {
		t.Fatal("unmapping part of a reservation")
	}
	if !s.Reserve(start+4*PageSize, PageSize) || s.Pointer(start+4*PageSize, 8, false) != 0 || !s.Put64(start+5*PageSize, 1) {
		t.Fatal("PROT_NONE or trailing stack fragment")
	}
}

func TestStackBudget(t *testing.T) {
	s := New(1)
	s.MaxPages = 3
	if !s.Stack(0, 3*PageSize) || s.CommittedPages() != 3 || s.Map(3*PageSize, PageSize, Read, false) {
		t.Fatal("stack reservation not charged")
	}
	if !s.Protect(0, 2*PageSize, Read) || !s.Put64(2*PageSize, 1) || s.CommittedPages() != 3 {
		t.Fatal("charged a fault or protection change twice")
	}
	s.Unmap(PageSize, PageSize)
	if !s.Map(3*PageSize, PageSize, Read, false) || s.CommittedPages() != 3 {
		t.Fatal("stack hole not released")
	}
}

func TestPrivateFileMapping(t *testing.T) {
	b := make([]byte, 2*PageSize+1)
	b[0], b[PageSize], b[2*PageSize] = 1, 2, 3
	s := New(1)
	if !s.MapImage(0, 4*PageSize, Read|Write, b) || s.Pages[0].Data != (*[PageSize]byte)(b) {
		t.Fatal("complete immutable pages not shared")
	}
	if s.Uint64(2*PageSize) != 3 || s.Uint64(3*PageSize) != 0 {
		t.Fatal("partial page not zero-padded")
	}
	c := s.Fork()
	if !s.Put64(0, 42) || c.Uint64(0) != 1 || b[0] != 1 {
		t.Fatal("write escaped MAP_PRIVATE")
	}
	if c.Pointer(PageSize, 8, true) == s.Pointer(PageSize, 8, false) || !c.Put64(PageSize, 42) || b[PageSize] != 2 {
		t.Fatal("direct writes retained alias of immutable file")
	}
}

func TestStringAcrossPages(t *testing.T) {
	s := New(1)
	at := uint64(PageSize - 2)
	if !s.Stack(0, 2*PageSize) || !s.Write(at, []byte("word\x00")) {
		t.Fatal("write")
	}
	if got, ok := s.String(at); !ok || got != "word" {
		t.Fatal(got, ok)
	}
	s.Unmap(PageSize, PageSize)
	if _, ok := s.String(at); ok {
		t.Fatal("missing terminator")
	}
}

func TestReleaseSkipsAliasesAndClearsPrivatePages(t *testing.T) {
	b := make([]byte, PageSize)
	b[0] = 99
	s := New(1)
	if !s.MapImage(0, PageSize, Read, b) || !s.Map(PageSize, PageSize, Read|Write, true) || !s.Map(2*PageSize, PageSize, Read|Write, false) {
		t.Fatal("map")
	}
	s.Put64(PageSize, 1)
	s.Put64(2*PageSize, 2)
	child := s.Fork()
	if !s.Put64(2*PageSize, 3) {
		t.Fatal("COW")
	}
	s.Release()
	other := New(1)
	if !other.Map(0, 4*PageSize, Read|Write, false) {
		t.Fatal("new address space")
	}
	for a := uint64(0); a < 4*PageSize; a += PageSize {
		if other.Uint64(a) != 0 || !other.Put64(a, 42) {
			t.Fatal("reused private data was visible")
		}
	}
	if child.Uint64(0) != 99 || child.Uint64(PageSize) != 1 || child.Uint64(2*PageSize) != 2 || b[0] != 99 {
		t.Fatal("a shared mapping was reclaimed early")
	}
}

func TestLastForkOwnerKeepsPrivatePage(t *testing.T) {
	s := New(1)
	if !s.Map(0, 2*PageSize, Read|Write, false) || !s.Put64(0, 7) || !s.Put64(PageSize, 9) {
		t.Fatal("initialize")
	}
	original := s.Pointer(0, 8, true)
	c := s.Fork()
	nested := c.Fork()
	s.Release()
	if !nested.Protect(0, PageSize, Read) || nested.Put64(0, 11) || !c.Put64(0, 15) || nested.Uint64(0) != 7 {
		t.Fatal("changed fork permissions or contents leaked")
	}
	if c.Pointer(0, 8, true) != original {
		t.Fatal("sole owner copied an exclusive page")
	}
	nested.Unmap(PageSize, PageSize)
	nested.Release()
	if c.Uint64(PageSize) != 9 || !c.Put64(PageSize, 33) {
		t.Fatal("unmap or release reclaimed a surviving alias")
	}
}

func TestFrozenImageInvalidation(t *testing.T) {
	s := New(1)
	if !s.Map(0, 2*PageSize, Read|Exec, false) ||
		!s.Load(0, []byte{1}) || !s.Load(PageSize, []byte{2}) ||
		!s.Map(4*PageSize, PageSize, Read|Write, false) {
		t.Fatal("initialize")
	}
	s.FreezeImage()
	c := s.Fork()
	id := s.CodeIdentity()
	if id == 0 || c.CodeIdentity() != id || c.CommittedPages() != 3 || c.Free(0, PageSize) {
		t.Fatal("frozen mappings lost at fork")
	}
	seen := map[uint64]bool{}
	for addr := range c.AllPages {
		seen[addr] = true
	}
	if len(seen) != 3 || !seen[0] || !seen[PageSize] || !seen[4*PageSize] {
		t.Fatal("wrong page enumeration", seen)
	}
	if !c.Put64(4*PageSize, 5) || c.CodeIdentity() != id {
		t.Fatal("private data invalidated code")
	}
	if !c.Protect(0, PageSize, Read|Write|Exec) || c.CodeIdentity() == id {
		t.Fatal("mprotect retained identity")
	}
	protected := c.CodeIdentity()
	if !c.Put32(0, 3) || c.CodeIdentity() == protected || s.Uint64(0) != 1 {
		t.Fatal("code mutation or identity leaked to parent")
	}
	other := s.Fork()
	other.Unmap(0, PageSize)
	if other.CodeIdentity() == id || !other.Free(0, PageSize) || other.Uint64(PageSize) != 2 || s.CodeIdentity() != id {
		t.Fatal("unmap leaked across image references")
	}
	replaced := s.Fork()
	if !replaced.Map(0, PageSize, Read, false) || replaced.CodeIdentity() == id || replaced.Uint64(0) != 0 {
		t.Fatal("replacement retained code identity")
	}
	patched := s.Fork()
	if !patched.Load(PageSize, []byte{4}) || patched.CodeIdentity() == id || patched.Uint64(PageSize) != 4 || s.Uint64(PageSize) != 2 {
		t.Fatal("loader patch mutated another process")
	}
}
