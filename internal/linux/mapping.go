package linux

import "github.com/ClarkQAQ/podkit/internal/memory"

const (
	sealSeal = 1 << iota
	sealShrink
	sealGrow
	sealWrite
	sealFutureWrite
	sealExec
	sealWrites = sealWrite | sealFutureWrite
)

func (f *file) seals() uint64 {
	if f.memfd == nil {
		return 0
	}
	return *f.memfd
}

func (t *task) addSeals(f *file, seals uint64) int64 {
	if f.memfd == nil || seals&^(sealSeal|sealShrink|sealGrow|sealWrites|sealExec) != 0 {
		return -22
	}
	if f.flags&3 == 0 || f.seals()&sealSeal != 0 {
		return -1
	}
	info := f.node.Stat()
	if seals&sealExec != 0 && info.Mode&0111 != 0 {
		seals |= sealShrink | sealGrow | sealWrites
	}
	if seals&sealWrite != 0 && f.seals()&sealWrite == 0 {
		for _, p := range t.tasks {
			if p.Space == nil {
				continue
			}
			for _, m := range p.Memfd {
				if m.Inode == info.Ino && m.MayWrite {
					return -16
				}
			}
		}
	}
	*f.memfd |= seals
	return 0
}

func (t *task) protectRange(addr, size uint64, prot uint8, key int32) int64 {
	if !memory.Valid(addr, size) {
		return -12
	}
	end := memory.Up(addr + size)
	var err int64
	// Linux applies permissions in address order up to the first failing VMA.
	for _, r := range t.Sealed {
		if addr < r[1] && r[0] < end {
			end, err = max(addr, r[0]), -1
		}
	}
	if prot&memory.Write != 0 {
		for a, m := range t.Memfd {
			if a >= addr && a < end && !m.MayWrite {
				end, err = a, -13
			}
		}
	}
	if end > addr {
		if key < 0 && prot == memory.Exec && t.isX86() {
			if _, _, ok := t.Mapping(addr); !ok {
				return -12
			}
			key = t.executeOnlyKey()
		}
		complete := t.ProtectPrefix(addr, end-addr, prot, key)
		if key >= 0 && t.X86 != nil {
			t.UseKeyRights(t.X86.PKRU)
		}
		if !complete {
			return -12
		}
	}
	return err
}

func (t *task) sealed(addr, n uint64) bool {
	if n == 0 {
		return false
	}
	for _, r := range t.Sealed {
		if addr < r[1] && r[0] < addr+n {
			return true
		}
	}
	return false
}

func (t *task) mseal(addr, n, flags uint64) int64 {
	if flags != 0 || addr&memory.Mask != 0 || addr+n < addr || memory.Up(n) < n {
		return -22
	}
	if n == 0 {
		return 0
	}
	if !memory.Valid(addr, n) {
		return -12
	}
	end := memory.Up(addr + n)
	if !t.mappedSpan(addr, end) {
		return -12
	}
	kept := t.Sealed[:0]
	for _, r := range t.Sealed {
		if r[0] <= end && addr <= r[1] {
			addr, end = min(addr, r[0]), max(end, r[1])
		} else {
			kept = append(kept, r)
		}
	}
	t.Sealed = append(kept, [2]uint64{addr, end})
	return 0
}

func (t *task) mappedSpan(addr, end uint64) bool {
	if (end-addr)/memory.PageSize <= uint64(len(t.Pages)) {
		for a := addr; a < end; a += memory.PageSize {
			if t.Free(a, memory.PageSize) {
				return false
			}
		}
		return true
	}
	left := end - addr
	// Sparse reservations cover both populated and untouched pages.
	for _, r := range t.Reserved {
		if lo, hi := max(r.Start, addr), min(r.End, end); lo < hi {
			left -= hi - lo
		}
	}
	for a, p := range t.AllPages {
		if a >= addr && a < end && !p.NoReserve() {
			left -= memory.PageSize
		}
	}
	return left == 0
}

func (t *task) remapFilePages(addr, n, prot, offset, flags uint64) int64 {
	addr, n = memory.Down(addr), memory.Down(n)
	if prot != 0 || n == 0 || !memory.Valid(addr, n) || offset > ((1<<63)-1-n)/memory.PageSize {
		return -22
	}
	if t.sealed(addr, n) {
		return -1
	}
	first := t.PageAt(addr)
	if ref, ok := t.SharedAnon[addr]; ok {
		if !t.RemapAnonymous(addr, n, offset, ref.File) {
			return -22
		}
		return 0
	}
	if first == nil || !first.Shared || first.Data == nil {
		return -22
	}
	refs := t.fs().SharedPages()
	ref, ok := refs[first.Data]
	if !ok {
		return -22
	}
	for a := addr; a < addr+n; a += memory.PageSize {
		p := t.PageAt(a)
		if p == nil || !p.Shared || p.Prot != first.Prot || refs[p.Data].Ino != ref.Ino {
			return -22
		}
	}
	node, err := t.fs().Reopen("", ref.Ino, 0)
	if err != nil {
		return errno(err)
	}
	defer node.Close()
	pages := make([]*[memory.PageSize]byte, n/memory.PageSize)
	if _, err := node.MapShared(int64(offset)*memory.PageSize, pages, true, t.hasCapability(capSysResource)); err != nil {
		return errno(err)
	}
	base := int64(offset) * memory.PageSize
	mapping := t.fs().HoldMapping(ref.Ino, base, len(pages))
	if !t.Map(addr, n, first.Prot, true) {
		if mapping != nil {
			for i := range pages {
				mapping.ReleasePage(base + int64(i)*memory.PageSize)
			}
		}
		return -12
	}
	for i, page := range pages {
		a := addr + uint64(i)*memory.PageSize
		t.PageAt(a).Data = page
		if mapping != nil {
			t.BindFile(a, mapping, base+int64(i)*memory.PageSize)
		}
	}
	if !t.checkMappings(addr, n) {
		return -12
	}
	return 0
}
