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
	left := end - addr
	// Reservations include sparse PROT_NONE mappings that have no page objects.
	for _, r := range t.Reserved {
		if lo, hi := max(r.Start, addr), min(r.End, end); lo < hi {
			left -= hi - lo
		}
	}
	for a := range t.AllPages {
		if a >= addr && a < end {
			left -= memory.PageSize
		}
	}
	if left != 0 {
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

func (t *task) remapFilePages(addr, n, prot, offset, flags uint64) int64 {
	addr, n = memory.Down(addr), memory.Down(n)
	if prot != 0 || n == 0 || !memory.Valid(addr, n) || offset > ((1<<63)-1-n)/memory.PageSize {
		return -22
	}
	if t.sealed(addr, n) {
		return -1
	}
	first := t.PageAt(addr)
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
	for i := range pages {
		pages[i], err = node.SharedPageAs(int64(offset+uint64(i))*memory.PageSize, t.hasCapability(capSysResource))
		if err != nil {
			return errno(err)
		}
	}
	if !t.Map(addr, n, first.Prot, true) {
		return -12
	}
	for i, page := range pages {
		t.PageAt(addr + uint64(i)*memory.PageSize).Data = page
	}
	return 0
}
