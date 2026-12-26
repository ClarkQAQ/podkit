package memory

import (
	"encoding/binary"
	"sync/atomic"
	"unsafe"
)

// View borrows a fixed page table for one parallel user-mode interval.
// The scheduler joins every borrower before any mapping change. Operations
// requiring a fault, COW or executable write retry on Space after that join.
type View struct {
	space     *Space
	keyRights uint32
}

func (s *Space) View() View {
	return s.ViewWithRights(s.KeyRights)
}

// Parallel tasks borrow the same mappings but each reads its own PKRU.
func (s *Space) ViewWithRights(rights uint32) View {
	s.CodeIdentity()
	if len(s.ProtectionKeys) == 0 {
		rights &= 3
	}
	return View{space: s, keyRights: rights}
}

func (v *View) CodeIdentity() uint64 { return v.space.identity }

func (v *View) CodePage(addr uint64) *[PageSize]byte {
	return v.space.CodePage(addr)
}

func (v *View) FetchPage(addr uint64) *[PageSize]byte {
	return v.CodePage(Down(addr))
}

func (v *View) FetchByte(addr uint64) (byte, bool) {
	p := v.FetchPage(addr)
	if p == nil {
		return 0, false
	}
	return p[addr&Mask], true
}

func (v *View) Fetch(addr uint64) (uint32, bool) {
	p := v.CodePage(addr)
	if p == nil {
		return 0, false
	}
	return binary.LittleEndian.Uint32(p[addr&Mask:]), true
}

func (v *View) page(addr, size uint64, write bool) *Page {
	p := v.space.PageAt(addr)
	if p == nil || p.Data == nil || size > PageSize-(addr&Mask) || v.space.trapped(addr, p, write, v.keyRights) {
		return nil
	}
	if write {
		if p.Prot&(Write|Exec) != Write || p.copyOnWrite() || !p.Dirty {
			return nil
		}
	} else if !v.space.readable(p) {
		return nil
	}
	return p
}

func (v *View) Pointer(addr, size uint64, write bool) uintptr {
	p := v.page(addr, size, write)
	if p == nil {
		return 0
	}
	return uintptr(unsafe.Pointer(&p.Data[addr&Mask]))
}

// Access mutable backing in aligned words, including subword stores that
// share a word with a native store from another CPU. Large transfers may
// span several words, but cannot partially fault.
func (v *View) Read(addr uint64, dst []byte) bool {
	p := v.page(addr, uint64(len(dst)), false)
	if p == nil {
		return false
	}
	if p.backing == borrowed {
		copy(dst, p.Data[addr&Mask:])
		return true
	}
	for off := addr & Mask; len(dst) != 0; {
		var word [8]byte
		binary.LittleEndian.PutUint64(word[:], atomic.LoadUint64((*uint64)(unsafe.Pointer(&p.Data[off&^7]))))
		n := copy(dst, word[off&7:])
		dst = dst[n:]
		off += uint64(n)
	}
	return true
}

func (v *View) Write(addr uint64, src []byte) bool {
	p := v.page(addr, uint64(len(src)), true)
	if p == nil {
		return false
	}
	for off := addr & Mask; len(src) != 0; {
		ptr := (*uint64)(unsafe.Pointer(&p.Data[off&^7]))
		n := min(8-int(off&7), len(src))
		if n == 8 {
			atomic.StoreUint64(ptr, binary.LittleEndian.Uint64(src))
		} else {
			for {
				old := atomic.LoadUint64(ptr)
				var word [8]byte
				binary.LittleEndian.PutUint64(word[:], old)
				copy(word[off&7:], src[:n])
				if atomic.CompareAndSwapUint64(ptr, old, binary.LittleEndian.Uint64(word[:])) {
					break
				}
			}
		}
		src = src[n:]
		off += uint64(n)
	}
	return true
}

func (v *View) WriteAtomic(addr uint64, src []byte) bool {
	// Write already validates the whole range and defers page crossings.
	return v.Write(addr, src)
}
