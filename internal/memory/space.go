// Package memory maps guest addresses independently of the host's page size.
package memory

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"
)

const (
	PageSize = 4096
	Mask     = PageSize - 1
	Read     = 1
	Write    = 2
	Exec     = 4
	Limit    = 1 << 48
)

type backing uint8

const (
	owned backing = iota
	anonymous
	noReserve // anonymous page charged on fault, released on discard
	borrowed  // immutable file or executable image
)

type Page struct {
	Data     *[PageSize]byte
	Prot     uint8
	Shared   bool
	Dirty    bool
	backing  backing
	forkRefs uint32 // extra private owners beyond the current one
}

func (p *Page) copyOnWrite() bool { return p.backing == borrowed || p.forkRefs != 0 }

func (p *Page) Anonymous() bool { return p.backing == anonymous || p.backing == noReserve }

// NoReserve reports whether this page also belongs to a sparse reservation.
func (p *Page) NoReserve() bool { return p.backing == noReserve }

// PrivateOwners counts processes sharing private page data via fork.
// Shared and borrowed mappings need to be counted by backing address.
func (p *Page) PrivateOwners() int {
	if p.Shared || p.backing == borrowed {
		return 0
	}
	return 1 + int(p.forkRefs)
}

type Reservation struct {
	Start, End uint64
	Prot       uint8 // zero for PROT_NONE, otherwise fault in private pages on access
	NoReserve  bool  // MAP_NORESERVE charges pages on access, even after mprotect
}

func (r Reservation) Committed() bool { return r.Prot != 0 && !r.NoReserve }

// MemfdPage records VM_MAYWRITE at mmap time. F_SEAL_FUTURE_WRITE preserves
// this permission on existing shared mappings, including read-only ones.
type MemfdPage struct {
	Inode    uint64
	MayWrite bool
}

type segment struct {
	start, end uint64
	pages      []*Page
}

type Space struct {
	Admit                Admission
	MemoryFault          bool
	Barriers             uint32
	Keys                 uint16
	ExecuteKey           int8
	ReadExec             bool
	KeyRights            uint32
	ProtectionKeys       map[uint64]uint8
	Guards               map[uint64]uint8
	DontFork, WipeOnFork []AdviceRange
	SharedAnon           map[uint64]SharedOffset
	fileMappings         map[uint64]fileMapping
	immutable            []segment
	staticPages          uint64
	identity             uint64
	Reserved             []Reservation    // ordered ranges, including resident MAP_NORESERVE pages
	reservedPages        uint64           // committed but not yet populated
	Pages                map[uint64]*Page // excludes shared immutable image runs
	Brk, Heap, Next      uint64
	Version, CodeVersion uint64
	MaxPages             uint64
	Fault                uint64
	FaultAccess          uint8
	UserMode             bool
	userCopy             bool
	UserLockLimit        uint64
	Traps                map[uint64]Trap
	secrets              map[uint64]secretMapping
	Locked               map[uint64]bool
	LockFuture           uint8
	NUMA                 map[uint64]uint32
	Memfd                map[uint64]MemfdPage
	Sealed               [][2]uint64
}

func New(mib int) *Space {
	return &Space{Keys: 1, ExecuteKey: -1, Pages: make(map[uint64]*Page), Next: 0x100000000, MaxPages: uint64(mib) * 256}
}

func Down(addr uint64) uint64   { return addr &^ Mask }
func Up(addr uint64) uint64     { return Down(addr + Mask) }
func Valid(addr, n uint64) bool { return addr < Limit && n <= Limit-addr }

// FreezeImage shares immutable ELF mappings as contiguous runs. Mutable
// mappings retain normal page-table entries and fork semantics.
func (s *Space) FreezeImage() {
	if len(s.immutable) != 0 {
		return
	}
	small := make(map[uint64]*Page)
	for _, addr := range slices.Sorted(maps.Keys(s.Pages)) {
		p := s.Pages[addr]
		if p.Shared || p.backing == noReserve || p.Prot&Write != 0 || p.Data == nil || p.forkRefs != 0 {
			small[addr] = p
			continue
		}
		p.backing = borrowed
		if len(s.immutable) == 0 || s.immutable[len(s.immutable)-1].end != addr {
			s.immutable = append(s.immutable, segment{start: addr})
		}
		last := &s.immutable[len(s.immutable)-1]
		last.end = addr + PageSize
		last.pages = append(last.pages, p)
		s.staticPages++
	}
	s.Pages = small
}

// PageAt looks up an existing mapping without faulting in a stack page.
func (s *Space) PageAt(addr uint64) *Page {
	for _, r := range s.immutable {
		if addr >= r.start && addr < r.end {
			return r.pages[(addr-r.start)/PageSize]
		}
	}
	return s.Pages[Down(addr)]
}

// AllPages includes immutable image mappings for snapshots and /proc.
func (s *Space) AllPages(yield func(uint64, *Page) bool) {
	for a, p := range s.Pages {
		if !yield(a, p) {
			return
		}
	}
	for _, r := range s.immutable {
		for i, p := range r.pages {
			if !yield(r.start+uint64(i)*PageSize, p) {
				return
			}
		}
	}
}

// Materialize the shared page table only when a mapping operation touches
// a frozen range. A fork retains its own original mappings.
func (s *Space) splitImage(addr, n uint64) {
	for _, r := range s.immutable {
		if addr >= r.end || addr+n <= r.start {
			continue
		}
		for _, r := range s.immutable {
			for i, p := range r.pages {
				s.Pages[r.start+uint64(i)*PageSize] = p
			}
		}
		s.staticPages = 0
		s.immutable = nil
		return
	}
}

func (s *Space) conflict(addr, n uint64) uint64 {
	for _, r := range s.immutable {
		if addr < r.end && addr+n > r.start {
			return r.end
		}
	}
	if i := s.reservationIndex(addr); i < len(s.Reserved) && s.Reserved[i].Start < addr+n {
		return s.Reserved[i].End
	}
	if n/PageSize > uint64(len(s.Pages)) {
		for a := range s.Pages {
			if a >= Down(addr) && a < addr+n {
				return a + PageSize
			}
		}
	} else {
		for a := Down(addr); a < addr+n; a += PageSize {
			if s.Pages[a] != nil {
				return a + PageSize
			}
		}
	}
	return 0
}
func (s *Space) Free(addr, n uint64) bool { return Valid(addr, n) && s.conflict(addr, n) == 0 }
func (s *Space) Alloc(n uint64) uint64 {
	a := s.FindFree(s.Next, Limit, n)
	if a != 0 {
		s.Next = a + Up(n)
	}
	return a
}

// FindFree finds a page-aligned range inside [start, end) without advancing Next.
func (s *Space) FindFree(start, end, n uint64) uint64 {
	if start >= end || end > Limit || n == 0 || n > end-start {
		return 0
	}
	for a := Up(start); a+n <= Down(end); {
		next := s.conflict(a, n)
		if next == 0 {
			return a
		}
		a = next
	}
	return 0
}

func (s *Space) Reserve(addr, n uint64) bool {
	return s.reserve(addr, n, Reservation{})
}

func (s *Space) MapNoReserve(addr, n uint64, prot uint8) bool {
	return s.reserve(addr, n, Reservation{Prot: prot, NoReserve: true})
}

func (s *Space) NoReserve(a uint64) bool {
	if p := s.PageAt(a); p != nil {
		return p.NoReserve()
	}
	r, _ := s.reservation(a)
	return r.NoReserve
}

func (s *Space) reserve(addr, n uint64, r Reservation) bool {
	if n == 0 || addr&Mask != 0 || !Valid(addr, n) {
		return false
	}
	s.Unmap(addr, n)
	r.Start, r.End = addr, Up(addr+n)
	s.addReservation(r)
	return true
}

// Stack reserves the address range for the process stack. A process that only
// uses its first page does not need thousands of empty page descriptors.
func (s *Space) Stack(addr, n uint64) bool {
	if n == 0 || addr&Mask != 0 || !s.Free(addr, n) || s.CommittedPages()+Up(n)/PageSize > s.MaxPages {
		return false
	}
	s.addReservation(Reservation{Start: addr, End: Up(addr + n), Prot: Read | Write})
	return true
}

// CommittedPages includes private stack pages that have not yet faulted in.
// PROT_NONE and MAP_NORESERVE reservations consume address space only.
func (s *Space) CommittedPages() uint64 {
	return uint64(len(s.Pages)) + s.staticPages + s.reservedPages
}

// CanReplace checks whether a replacement mapping can commit charge bytes
// after reclaiming the pages currently mapped in [addr, addr+n).
func (s *Space) CanReplace(addr, n, charge uint64) bool {
	count := Up(charge) / PageSize
	if count > s.MaxPages {
		return false
	}
	used := s.CommittedPages()
	if used+count <= s.MaxPages {
		return true
	}
	end := Up(addr + n)
	for _, r := range s.Reserved[s.reservationIndex(addr):] {
		if r.Start >= end {
			break
		}
		if r.Committed() {
			used -= (min(r.End, end) - max(r.Start, addr)) / PageSize
		}
	}
	if (end-addr)/PageSize > uint64(len(s.Pages))+s.staticPages {
		for a := range s.AllPages {
			if a >= addr && a < end {
				used--
			}
		}
	} else {
		for a := addr; a < end; a += PageSize {
			if s.PageAt(a) != nil {
				used--
			}
		}
	}
	return used+count <= s.MaxPages
}

// Mapping returns permissions and sharing without faulting a page in.
func (s *Space) Mapping(a uint64) (prot uint8, shared, ok bool) {
	if p := s.PageAt(a); p != nil {
		prot, shared, ok = p.Prot, p.Shared, true
	} else {
		r, found := s.reservation(a)
		prot, ok = r.Prot, found
	}
	if nominal, guarded := s.Guards[Down(a)]; guarded {
		prot = nominal
	}
	return prot, shared, ok
}

// MapAnonymousPage preserves the original charging policy on fault and restore.
func (s *Space) MapAnonymousPage(a uint64, prot uint8, unreserved bool) bool {
	kind := anonymous
	if unreserved {
		kind = noReserve
	}
	return s.mapPages(a, PageSize, prot, false, kind, nil)
}

func (s *Space) faultPage(a uint64) *Page {
	if r, _ := s.reservation(a); r.Prot != 0 && s.MapAnonymousPage(a, r.Prot, r.NoReserve) {
		return s.Pages[a]
	}
	return nil
}

// Populate brings a guest page into memory without making it dirty.
func (s *Space) Populate(a uint64) bool {
	a = Down(a)
	if _, guarded := s.Guards[a]; guarded {
		return false
	}
	p := s.PageAt(a)
	if p == nil {
		p = s.faultPage(a)
	}
	if p == nil || s.trapped(a, p, false, s.KeyRights) || p.Shared && !s.accessSecret(a, p, false) {
		return false
	}
	if p.Data == nil && s.Admit != nil && !s.Admit(1, nil, 0) {
		return false
	}
	p.bytes()
	return true
}

func (s *Space) Map(addr, n uint64, prot uint8, shared bool) bool {
	return s.mapPages(addr, n, prot, shared, owned, nil)
}

// MapAnonymous maps private pages whose contents can be discarded and
// faulted back in as zeros. File mappings retain their backing after COW.
func (s *Space) MapAnonymous(addr, n uint64, prot uint8) bool {
	return s.mapPages(addr, n, prot, false, anonymous, nil)
}

// MapImage borrows complete pages of an immutable file until a private
// write. A short final page must be zero-padded independently.
func (s *Space) MapImage(addr, n uint64, prot uint8, data []byte) bool {
	return s.mapPages(addr, n, prot, false, owned, data)
}

func (s *Space) mapPages(addr, n uint64, prot uint8, shared bool, kind backing, data []byte) bool {
	if n == 0 || addr&Mask != 0 || !Valid(addr, n) {
		return false
	}
	if !s.CanReplace(addr, n, n) {
		return false
	}
	s.splitImage(addr, n)
	// MAP_NORESERVE retains the virtual range across faults and discards.
	if kind == noReserve {
		if r, _ := s.reservation(addr); !r.NoReserve || r.Prot != prot {
			s.release(addr, addr+PageSize)
			s.addReservation(Reservation{Start: addr, End: addr + PageSize, Prot: prot, NoReserve: true})
		}
	} else {
		s.release(addr, Up(addr+n))
	}
	if prot&Exec != 0 {
		s.CodeVersion++
		s.identity = 0
	}
	for a := addr; a < addr+n; a += PageSize {
		delete(s.Guards, a)
		if old := s.Pages[a]; old != nil {
			delete(s.ProtectionKeys, a)
			delete(s.SharedAnon, a)
			s.removeSpecial(a)
			s.changed(old.Prot)
			old.recycle()
		}
		p := &Page{Prot: prot, Shared: shared, backing: kind}
		if len(data) >= PageSize {
			p.Data, p.backing = (*[PageSize]byte)(data), borrowed
			data = data[PageSize:]
		} else if len(data) > 0 {
			copy(p.bytes()[:], data)
			data = nil
		}
		s.Pages[a] = p
	}
	return true
}

// Version tracks retired host page pointers. CodeVersion also changes
// when previously inaccessible code becomes executable.
func (s *Space) changed(prot uint8) {
	s.Version++
	if prot&Exec != 0 {
		s.CodeVersion++
		s.identity = 0
	}
}

// Discard drops private anonymous data without unmapping pages. A hole
// makes the result false but does not prevent discarding later pages.
func (s *Space) Discard(addr, n uint64) bool {
	if addr&Mask != 0 || !Valid(addr, n) {
		return false
	}
	end := Up(addr + n)
	remaining := end - addr
	for _, r := range s.Reserved[s.reservationIndex(addr):] {
		if r.Start >= end {
			break
		}
		remaining -= min(end, r.End) - max(addr, r.Start)
	}
	s.visitPages(addr, end, func(a uint64, p *Page) {
		if p.backing == noReserve {
			s.changed(p.Prot)
			delete(s.Pages, a)
			p.recycle()
			return
		}
		remaining -= PageSize
		if !p.Anonymous() || p.Data == nil {
			return
		}
		s.changed(p.Prot)
		if p.forkRefs != 0 {
			s.Pages[a] = &Page{Prot: p.Prot, backing: anonymous}
		} else {
			p.Dirty = false
		}
		p.recycle()
	})
	return remaining == 0
}

// Visit only resident pages, even for sparse ranges spanning many GiB.
func (s *Space) visitPages(addr, end uint64, visit func(uint64, *Page)) {
	if (end-addr)/PageSize > uint64(len(s.Pages))+s.staticPages {
		for a, p := range s.AllPages {
			if a >= addr && a < end {
				visit(a, p)
			}
		}
		return
	}
	for a := addr; a < end; a += PageSize {
		if p := s.PageAt(a); p != nil {
			visit(a, p)
		}
	}
}

func (s *Space) Unmap(addr, n uint64) {
	if !Valid(addr, n) {
		return
	}
	s.splitImage(addr, n)
	s.ClearPolicy(addr, n)
	s.release(addr, Up(addr+n))
	if n/PageSize > uint64(len(s.Pages)) {
		for a, p := range s.Pages {
			if a >= addr && a < addr+n {
				s.removeSpecial(a)
				s.changed(p.Prot)
				p.recycle()
				delete(s.Pages, a)
			}
		}
		return
	}
	for a := addr; a < addr+n; a += PageSize {
		if p := s.Pages[a]; p != nil {
			s.removeSpecial(a)
			s.changed(p.Prot)
			p.recycle()
		}
		delete(s.Pages, a)
	}
}

func (s *Space) ClearPolicy(addr, n uint64) {
	end := Up(addr + n)
	s.DontFork = exclude(s.DontFork, addr, end)
	s.WipeOnFork = exclude(s.WipeOnFork, addr, end)
	// A discarded MAP_NORESERVE page can still have a userfault registration.
	for a := range s.Traps {
		if a >= addr && a < end {
			s.removeTrap(a)
		}
	}
	for a := range s.Guards {
		if a >= addr && a < end {
			delete(s.Guards, a)
		}
	}
	for a := range s.ProtectionKeys {
		if a >= addr && a < addr+n {
			delete(s.ProtectionKeys, a)
		}
	}
	for a := range s.SharedAnon {
		if a >= addr && a < addr+n {
			delete(s.SharedAnon, a)
		}
	}
	for a := range s.Locked {
		if a >= addr && a < addr+n {
			delete(s.Locked, a)
		}
	}
	for a := range s.NUMA {
		if a >= addr && a < addr+n {
			delete(s.NUMA, a)
		}
	}
}

// Move transfers pages to a new, disjoint mapping. Retire the old
// translations without recycling pages that still belong to the process.
func (s *Space) Move(src, n, dst uint64) {
	s.splitImage(src, n)
	s.Unmap(dst, n)
	s.DontFork = moveAdvice(s.DontFork, src, n, dst)
	s.WipeOnFork = moveAdvice(s.WipeOnFork, src, n, dst)
	var moved []Reservation
	for _, r := range s.Reserved[s.reservationIndex(src):] {
		if r.Start >= src+n {
			break
		}
		r.Start, r.End = dst+(max(src, r.Start)-src), dst+(min(src+n, r.End)-src)
		moved = append(moved, r)
	}
	if len(moved) != 0 {
		s.release(src, src+n)
		s.addReservation(moved...)
	}
	move := func(off uint64) {
		if prot, guarded := s.Guards[src+off]; guarded {
			s.Guards[dst+off] = prot
			delete(s.Guards, src+off)
		}
		if m, ok := s.Memfd[src+off]; ok {
			s.Memfd[dst+off] = m
			delete(s.Memfd, src+off)
		}
		if m, ok := s.secrets[src+off]; ok {
			s.secrets[dst+off] = m
			delete(s.secrets, src+off)
		}
		if m, ok := s.fileMappings[src+off]; ok {
			s.fileMappings[dst+off] = m
			delete(s.fileMappings, src+off)
		}
		if _, ok := s.Traps[src+off]; ok {
			s.removeSpecial(src + off)
		}
		if s.Locked[src+off] {
			s.Locked[dst+off] = true
			delete(s.Locked, src+off)
		}
		if key := s.ProtectionKeys[src+off]; key != 0 {
			s.ProtectionKeys[dst+off] = key
			delete(s.ProtectionKeys, src+off)
		}
		if ref, ok := s.SharedAnon[src+off]; ok {
			s.SharedAnon[dst+off] = ref
			delete(s.SharedAnon, src+off)
		}
		if policy := s.NUMA[src+off]; policy != 0 {
			s.NUMA[dst+off] = policy
			delete(s.NUMA, src+off)
		}
		if p := s.Pages[src+off]; p != nil {
			s.changed(p.Prot)
			s.Pages[dst+off] = p
			delete(s.Pages, src+off)
		}
	}
	// Without per-address policies, only resident pages need attention.
	if n/PageSize > uint64(len(s.Pages)) &&
		len(s.Guards) == 0 && len(s.Locked) == 0 && len(s.ProtectionKeys) == 0 && len(s.NUMA) == 0 {
		for a := range s.Pages {
			if a >= src && a < src+n {
				move(a - src)
			}
		}
		return
	}
	for off := uint64(0); off < n; off += PageSize {
		move(off)
	}
}

func (s *Space) Protect(addr, n uint64, prot uint8) bool {
	return s.protect(addr, n, prot, false, -1)
}

// ProtectPrefix applies permissions up to the first hole, returning false if
// the range was incomplete. Linux mprotect retains this partial change.
func (s *Space) ProtectPrefix(addr, n uint64, prot uint8, key int32) bool {
	return s.protect(addr, n, prot, true, key)
}

func (s *Space) protect(addr, n uint64, prot uint8, partial bool, key int32) bool {
	if addr&Mask != 0 || !Valid(addr, n) {
		return false
	}
	s.splitImage(addr, n)
	if s.Admit != nil {
		var extra int64
		s.visitPages(addr, addr+n, func(a uint64, p *Page) {
			if p.Prot != prot && (p.forkRefs != 0 || p.Shared && p.Data == nil && s.SharedAnon[a].File != nil) {
				extra++
			}
		})
		if extra > 0 && !s.Admit(extra, nil, 0) {
			return false
		}
	}
	pages := s.CommittedPages()
	complete := true
	for a := addr; a < addr+n; a += PageSize {
		if _, guarded := s.Guards[a]; guarded || s.Pages[a] != nil {
			continue
		}
		old, ok := s.reservation(a)
		if !ok {
			if !partial {
				return false
			}
			n, complete = a-addr, false
			break
		}
		end := min(old.End, Up(addr+n))
		if !old.NoReserve && old.Prot == 0 && prot != 0 {
			pages += (end - a) / PageSize
			if pages > s.MaxPages {
				return false
			}
		}
		a = end - PageSize
	}
	for a := addr; a < addr+n; a += PageSize {
		p := s.Pages[a]
		if _, guarded := s.Guards[a]; guarded {
			s.Guards[a] = prot
		} else if p == nil || p.backing == noReserve {
			if r, _ := s.reservation(a); r.NoReserve || r.Prot == 0 && prot == 0 {
				end := min(r.End, Up(addr+n))
				if r.NoReserve && r.Prot != prot {
					s.visitPages(a, end, func(at uint64, page *Page) {
						s.protectPage(at, page, prot)
					})
				}
				if r.Prot != prot || s.Guards != nil || key >= 0 {
					s.release(a, end)
					r.Start, r.End, r.Prot = a, end, prot
					s.addReservation(r)
				}
				if key > 0 || len(s.ProtectionKeys) != 0 && (key == 0 || s.ExecuteKey >= 0) {
					for at := a; at < end; at += PageSize {
						s.protectKey(at, prot, key)
					}
				}
				a = end - PageSize
				continue
			}
			if !s.MapAnonymous(a, PageSize, prot) {
				return false
			}
		} else {
			s.protectPage(a, p, prot)
		}
		s.protectKey(a, prot, key)
	}
	return complete
}

func (s *Space) protectPage(a uint64, p *Page, prot uint8) {
	if prot == p.Prot {
		return
	}
	s.changed(prot | p.Prot)
	// The descriptor may be shared with a fork or executable image.
	if p.forkRefs != 0 {
		p = s.detach(a, p)
	} else if p.backing == borrowed || p.Shared {
		if p.Shared && s.SharedAnon[a].File != nil {
			p.bytes()
		}
		q := *p
		p = &q
		s.Pages[a] = p
	}
	p.Prot = prot
}

func (s *Space) protectKey(a uint64, prot uint8, next int32) {
	if next < 0 && prot != Exec && s.ExecuteKey >= 0 && s.ProtectionKeys[a] == uint8(s.ExecuteKey) {
		next = 0
	}
	if next >= 0 && s.ProtectionKeys[a] != uint8(next) {
		if next == 0 {
			delete(s.ProtectionKeys, a)
		} else {
			if s.ProtectionKeys == nil {
				s.ProtectionKeys = make(map[uint64]uint8)
			}
			s.ProtectionKeys[a] = uint8(next)
		}
		s.Version++
	}
}

var nextIdentity atomic.Uint64

// CodeIdentity is shared by forks until an executable page changes.
func (s *Space) CodeIdentity() uint64 {
	if s.identity == 0 {
		s.identity = nextIdentity.Add(1)
	}
	return s.identity
}

func (s *Space) Fork() *Space {
	s.CodeIdentity()
	s.Version++
	child := *s
	child.Traps = nil
	child.secrets = maps.Clone(s.secrets)
	child.UserMode = false
	child.userCopy = false
	child.FaultAccess = 0
	child.Locked = nil
	child.LockFuture = 0
	child.NUMA = maps.Clone(s.NUMA)
	child.ProtectionKeys = maps.Clone(s.ProtectionKeys)
	child.Guards = maps.Clone(s.Guards)
	child.DontFork = slices.Clone(s.DontFork)
	child.WipeOnFork = slices.Clone(s.WipeOnFork)
	child.SharedAnon = maps.Clone(s.SharedAnon)
	child.fileMappings = maps.Clone(s.fileMappings)
	for _, m := range child.fileMappings {
		m.file.RetainPage(m.offset)
	}
	child.Memfd = maps.Clone(s.Memfd)
	child.Sealed = slices.Clone(s.Sealed)
	child.Reserved = slices.Clone(s.Reserved)
	child.Pages = maps.Clone(s.Pages)
	for a, p := range s.Pages {
		if m, ok := s.secrets[a]; ok {
			m.file.refs++
		} else if p.Shared {
			p.bytes()
		} else if p.Data == nil {
			child.Pages[a] = &Page{Prot: p.Prot, backing: p.backing}
		} else if p.backing != borrowed {
			p.forkRefs++
		}
	}
	for _, r := range s.DontFork {
		child.Unmap(r.Start, r.End-r.Start)
	}
	for _, r := range child.WipeOnFork {
		child.SetGuard(r.Start, r.End, false)
		child.Discard(r.Start, r.End-r.Start)
	}
	return &child
}

var privatePages = sync.Pool{New: func() any { return new([PageSize]byte) }}

// ReapPrivate retires private pages of a dying task. Keep file-backed
// image data and shared mappings available until the last mm user exits.
func (s *Space) ReapPrivate() {
	for a, p := range s.Pages {
		if p.Shared || p.backing == borrowed {
			continue
		}
		s.removeSpecial(a)
		s.changed(p.Prot)
		p.recycle()
		delete(s.Pages, a)
	}
	s.Reserved = nil
	s.reservedPages = 0
}

// Release requires the last user of this address space to have detached.
// Private pages return to the pool once their last fork releases them.
func (s *Space) Release() {
	for a := range s.fileMappings {
		s.removeSpecial(a)
	}
	for a := range s.Traps {
		s.removeSpecial(a)
	}
	for a := range s.secrets {
		s.removeSpecial(a)
	}
	for _, p := range s.Pages {
		p.recycle()
	}
	s.Pages = nil
	s.immutable = nil
	s.staticPages = 0
	s.Reserved = nil
	s.reservedPages = 0
	s.identity = 0
}

func (p *Page) recycle() {
	if p.forkRefs != 0 {
		p.forkRefs--
	} else if p.Data != nil && !p.Shared && p.backing != borrowed {
		privatePages.Put(p.Data)
		p.Data = nil
	}
}

func (p *Page) bytes() *[PageSize]byte {
	if p.Data == nil {
		p.Data = privatePages.Get().(*[PageSize]byte)
		clear(p.Data[:])
	}
	return p.Data
}

// A private page's bytes and metadata stay shared until either process
// writes. Installing a private copy retires any read-only TLB entry.
func (s *Space) detach(addr uint64, p *Page) *Page {
	data := privatePages.Get().(*[PageSize]byte)
	*data = *p.Data
	if p.forkRefs != 0 {
		p.forkRefs--
	}
	q := &Page{Data: data, Prot: p.Prot, Dirty: p.Dirty}
	if p.Anonymous() {
		q.backing = p.backing
	}
	s.Pages[Down(addr)] = q
	return q
}

func (s *Space) Fetch(addr uint64) (uint32, bool) {
	p := s.PageAt(addr)
	if p != nil && p.Data == nil && p.Prot&Exec != 0 && (s.Traps != nil || s.secrets != nil) && s.specialFault(addr, p, Exec) {
		return 0, false
	}
	if addr&3 != 0 || p == nil || p.Prot&Exec == 0 || p.Data == nil {
		s.Fault = addr
		return 0, false
	}
	return binary.LittleEndian.Uint32(p.Data[addr&Mask:]), true
}

// CodePage lends a page until the next executable mapping change. Shared
// mappings can change behind our back and must stay in the interpreter.
func (s *Space) CodePage(addr uint64) *[PageSize]byte {
	p := s.PageAt(addr)
	if p == nil || p.Prot&Exec == 0 || p.Shared || addr&3 != 0 {
		return nil
	}
	return p.Data
}

// On x86, execute-only protection depends on PKRU. The PTE itself
// permits data reads even when the VMA does not request PROT_READ.
func (s *Space) readable(p *Page) bool {
	return p.Prot&Read != 0 || p.Prot == Exec && s.ReadExec
}

func (s *Space) Pointer(addr, n uint64, write bool) uintptr {
	p := s.PageAt(addr)
	if p == nil {
		p = s.faultPage(Down(addr))
	}
	if p == nil || n > PageSize-(addr&Mask) {
		return 0
	}
	if write && p.Prot&(Write|Exec) != Write || !write && !s.readable(p) {
		return 0
	}
	if s.trapped(addr, p, write, s.KeyRights) || p.Shared && !s.accessSecret(addr, p, false) {
		return 0
	}
	if !s.admit(p, addr, write) {
		return 0
	}
	if write {
		if p.copyOnWrite() {
			s.Version++
			p = s.detach(addr, p)
		}
		p.Dirty = true
	}
	return uintptr(unsafe.Pointer(&p.bytes()[addr&Mask]))
}

func (s *Space) Read(addr uint64, dst []byte) bool {
	for len(dst) > 0 {
		p := s.PageAt(addr)
		if p == nil {
			p = s.faultPage(Down(addr))
		}
		if p == nil || !s.readable(p) {
			s.Fault = addr
			return false
		}
		if (s.KeyRights != 0 || s.Traps != nil || s.secrets != nil) && s.specialFault(addr, p, Read) {
			return false
		}
		if !s.admit(p, addr, false) {
			return false
		}
		n := copy(dst, p.bytes()[addr&Mask:])
		addr += uint64(n)
		dst = dst[n:]
	}
	return true
}

func (s *Space) Write(addr uint64, src []byte) bool {
	if (s.KeyRights != 0 || s.Traps != nil || s.secrets != nil) && uint64(len(src)) > PageSize-(addr&Mask) {
		return s.WriteAtomic(addr, src)
	}
	return s.put(addr, src, Write)
}
func (s *Space) Load(addr uint64, src []byte) bool { return s.put(addr, src, 0) }
func (s *Space) put(addr uint64, src []byte, required uint8) bool {
	if required == 0 {
		s.splitImage(addr, uint64(len(src)))
	}
	for len(src) > 0 {
		p := s.PageAt(addr)
		if p == nil {
			p = s.faultPage(Down(addr))
		}
		if p == nil || p.Prot&required != required {
			s.Fault = addr
			return false
		}
		if (s.KeyRights != 0 || s.Traps != nil || s.secrets != nil) && (required != 0 || p.Shared) && s.specialFault(addr, p, required) {
			return false
		}
		if !s.admit(p, addr, true) {
			return false
		}
		if p.Prot&Exec != 0 || p.copyOnWrite() {
			s.changed(p.Prot)
		}
		if p.copyOnWrite() {
			p = s.detach(addr, p)
		}
		if required == Write {
			p.Dirty = true
		}
		n := copy(p.bytes()[addr&Mask:], src)
		addr += uint64(n)
		src = src[n:]
	}
	return true
}

func (s *Space) Uint64(addr uint64) uint64 {
	var b [8]byte
	s.Read(addr, b[:])
	return binary.LittleEndian.Uint64(b[:])
}
func (s *Space) Put64(addr, v uint64) bool {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return s.Write(addr, b[:])
}
func (s *Space) Put32(addr uint64, v uint32) bool {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return s.Write(addr, b[:])
}
func (s *Space) String(addr uint64) (string, bool) {
	var out []byte
	for len(out) < 131072 {
		p := s.PageAt(addr)
		if p == nil {
			p = s.faultPage(Down(addr))
		}
		if p == nil || !s.readable(p) || s.trapped(addr, p, false, s.KeyRights) || p.Shared && !s.accessSecret(addr, p, s.userCopy) {
			return "", false
		}
		if !s.admit(p, addr, false) {
			return "", false
		}
		b := p.bytes()[addr&Mask:]
		b = b[:min(len(b), 131072-len(out))]
		if end := bytes.IndexByte(b, 0); end >= 0 {
			if len(out) == 0 {
				return string(b[:end]), true
			}
			return string(append(out, b[:end]...)), true
		}
		out = append(out, b...)
		addr += uint64(len(b))
	}
	return "", false
}
