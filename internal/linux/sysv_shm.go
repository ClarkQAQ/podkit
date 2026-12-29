package linux

import "github.com/ClarkQAQ/podkit/internal/memory"

func (ipc *sysvIPC) setAttachments(space *memory.Space, segments map[uint64]int) {
	if ipc.attached == nil {
		ipc.attached = make(map[*memory.Space]map[uint64]int)
	}
	ipc.attached[space] = segments
}

func (ipc *sysvIPC) attaches(id int) int {
	count := 0
	for _, mappings := range ipc.attached {
		for _, n := range mappings {
			if n == id {
				count++
			}
		}
	}
	return count
}

func (t *task) attachSegment(id int, obj *ipcObject, addr, flags uint64) int64 {
	const readOnly, round, remap, exec = 010000, 020000, 040000, 0100000
	size := memory.Up(obj.Size)
	if addr == 0 {
		if flags&remap != 0 {
			return -22
		}
		addr = t.Alloc(size)
		if addr == 0 {
			return -12
		}
	} else {
		if flags&round != 0 {
			addr = memory.Down(addr)
		}
		if addr == 0 || addr&memory.Mask != 0 || !memory.Valid(addr, size) || flags&remap == 0 && !t.Free(addr, size) {
			return -22
		}
	}
	prot := uint8(memory.Read)
	if flags&readOnly == 0 {
		prot |= memory.Write
	}
	if flags&exec != 0 {
		prot |= memory.Exec
	}
	if t.sealed(addr, size) {
		return -1
	}
	if len(obj.pages) == 0 && !t.admitPages(int64(size/memory.PageSize), nil, 0) {
		return -12
	}
	if !t.Map(addr, size, prot, true) {
		return -12
	}
	if flags&remap != 0 {
		t.unmapSegments(addr, size)
	}
	if len(obj.pages) == 0 {
		obj.pages = make([]*[memory.PageSize]byte, size/memory.PageSize)
		for i := range obj.pages {
			obj.pages[i] = new([memory.PageSize]byte)
		}
	}
	for i, page := range obj.pages {
		t.PageAt(addr + uint64(i)*memory.PageSize).Data = page
	}
	if t.ipc.attached[t.Space] == nil {
		t.ipc.setAttachments(t.Space, make(map[uint64]int))
	}
	t.ipc.attached[t.Space][addr] = id
	t.ipc.Objects[id] = obj
	obj.Sent, obj.Sender = t.ipcTime(), t.Group
	return int64(addr)
}

func (t *task) detachSegment(s *memory.Space, addr uint64) {
	mappings := t.ipc.attached[s]
	id := mappings[addr]
	obj := t.ipc.Objects[id]
	delete(mappings, addr)
	if len(mappings) == 0 {
		delete(t.ipc.attached, s)
	}
	for i, page := range obj.pages {
		pos := addr + uint64(i)*memory.PageSize
		if p := s.PageAt(pos); p != nil && p.Data == page {
			s.Unmap(pos, memory.PageSize)
		}
	}
	obj.Received, obj.Sender = t.ipcTime(), t.Group
	if obj.Mode&01000 != 0 && t.ipc.attaches(id) == 0 {
		delete(t.ipc.Objects, id)
	}
}

func (t *task) unmapSegments(addr, size uint64) {
	for base, id := range t.ipc.attached[t.Space] {
		obj := t.ipc.Objects[id]
		if addr < base+obj.Size && base < addr+size {
			remaining := false
			for i, page := range obj.pages {
				if p := t.PageAt(base + uint64(i)*memory.PageSize); p != nil && p.Data == page {
					remaining = true
					break
				}
			}
			if !remaining {
				t.detachSegment(t.Space, base)
			}
		}
	}
}
