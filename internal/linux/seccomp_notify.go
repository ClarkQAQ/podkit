package linux

import "bytes"

// The task owns the notification while blocked. Use IDs for descriptor
// aliases and snapshots so no queued object holds a stale task pointer.
type seccompNotification struct {
	Filter, ID                            uint64
	Data                                  [16]uint32
	Sent, Replied, Continue, WaitKillable bool
	Result                                int64
}

func (k *Kernel) registerListener(f *file) {
	if k.listeners == nil {
		k.listeners = make(map[uint64]*file)
	}
	f.listenerOwner = k
	k.listeners[f.listener] = f
}

func (k *Kernel) closeListener(id uint64) {
	delete(k.listeners, id)
	for _, p := range k.tasks {
		if n := p.SeccompWait; n != nil && n.Filter == id && !n.Replied {
			p.replySeccomp(-38, false)
		}
	}
}

func (t *task) clearSeccompWait() {
	if n := t.SeccompWait; n != nil {
		t.SeccompWait = nil
		if f := t.listeners[n.Filter]; f != nil {
			t.updateEdges(f)
		}
	}
}

func (t *task) resumeNotification(n *seccompNotification) (int64, bool) {
	if !n.Replied {
		return t.block(), true
	}
	// CONTINUE can enter a blocking syscall. Its scheduler retries
	// belong to this same request until the syscall retires.
	if !n.Continue {
		t.clearSeccompWait()
		// All signed 64-bit values are legal replies, including the
		// internal sentinel that preserves the current registers.
		if n.Result == resume {
			t.X[0] = uint64(n.Result)
			if t.X86 != nil {
				t.X86.R[0] = uint64(n.Result)
			}
		}
	}
	return n.Result, !n.Continue
}

func (t *task) notifySyscall(filter *seccompFilter, data [16]uint32) (int64, bool) {
	id := filter.ID
	f := t.listeners[id]
	if f == nil {
		return -38, true
	}
	t.filterID++
	t.SeccompWait = &seccompNotification{Filter: id, ID: t.filterID, Data: data, WaitKillable: filter.WaitKillable}
	t.updateEdges(f)
	notifyReady(t.Kernel.ready)
	return t.block(), true
}

func (t *task) replySeccomp(ret int64, cont bool) {
	n := t.SeccompWait
	n.Result, n.Continue, n.Replied = ret, cont, true
	notifyReady(t.wake)
	notifyReady(t.Kernel.ready)
}

func (k *Kernel) listenerReady(id uint64, events uint16) uint16 {
	var pending uint16
	hup := uint16(16)
	for _, p := range k.tasks {
		if p.Exited {
			continue
		}
		for _, f := range p.SeccompFilters {
			if f.ID == id {
				hup = 0
				break
			}
		}
		if n := p.SeccompWait; n != nil && n.Filter == id && !n.Replied {
			if n.Sent {
				pending |= 4 | 256
			} else {
				pending |= 1 | 64
			}
		}
	}
	return pending&events | hup
}

func (t *task) receiveSeccomp(id, ptr uint64) int64 {
	var data [80]byte
	if !t.Read(ptr, data[:]) {
		return -14
	}
	if data != [80]byte{} {
		return -22
	}
	var next *task
	for _, p := range t.tasks {
		n := p.SeccompWait
		if !p.Exited && n != nil && n.Filter == id && !n.Sent && (next == nil || n.ID < next.SeccompWait.ID) {
			next = p
		}
	}
	if next == nil {
		if t.listenerReady(id, 0)&16 != 0 {
			return -2
		}
		return t.block()
	}
	n := next.SeccompWait
	le.PutUint64(data[:], n.ID)
	le.PutUint32(data[8:], uint32(next.ID))
	for i, v := range n.Data {
		le.PutUint32(data[16+4*i:], v)
	}
	if !t.Write(ptr, data[:]) {
		return -14
	}
	n.Sent = true
	return 0
}

func (t *task) listenerIOCTL(id, req, ptr uint64) int64 {
	const (
		recv     = 0xc0502100
		send     = 0xc0182101
		valid    = 0x40082102
		oldValid = 0x80082102
		setFlags = 0x40082104
	)
	var hdr [24]byte
	size := 8
	switch req {
	case recv:
		return t.receiveSeccomp(id, ptr)
	case setFlags:
		if ptr&^1 != 0 {
			return -22
		}
		return 0
	case valid, oldValid:
	case send:
		size = 24
	default:
		if req&0xffff != 0x2103 {
			return -22
		}
		size = int(req >> 16 & 0x3fff)
		if size < 24 || size >= 4096 {
			return -22
		}
		if size > 24 {
			extra := make([]byte, size-24)
			if !t.Read(ptr+24, extra) {
				return -14
			}
			if len(bytes.Trim(extra, "\x00")) != 0 {
				return -7
			}
			size = 24
		}
	}
	if !t.Read(ptr, hdr[:size]) {
		return -14
	}
	num := le.Uint64(hdr[:])
	val, errno, flags := le.Uint64(hdr[8:]), le.Uint32(hdr[16:]), le.Uint32(hdr[20:])
	var source *file
	var mode uint32
	if req == send {
		if flags > 1 || flags == 1 && (val != 0 || errno != 0) {
			return -22
		}
	} else if size == 24 {
		mode = le.Uint32(hdr[8:])
		if mode&^3 != 0 || flags&^cloexec != 0 || mode&1 == 0 && errno != 0 {
			return -22
		}
		source = t.fds[int(le.Uint32(hdr[12:]))]
		if source == nil {
			return -9
		}
	}
	for _, p := range t.tasks {
		n := p.SeccompWait
		if p.Exited || n == nil || n.Filter != id || n.ID != num {
			continue
		}
		if size == 8 {
			if n.Sent && !n.Replied {
				return 0
			}
			return -2
		}
		if !n.Sent || n.Replied {
			return -115
		}
		if req == send {
			result := int64(val)
			if errno != 0 {
				result = int64(int32(errno))
			}
			p.replySeccomp(result, flags == 1)
			return 0
		}
		fd := 0
		if mode&1 != 0 {
			fd = int(errno)
			if uint64(fd) >= p.limit(7)[0] {
				return -9
			}
			if old := p.fds[fd]; old != nil && old != source {
				p.closefd(fd)
			}
		}
		ret := int64(fd)
		if mode&1 != 0 && p.fds[fd] == source {
			p.clo[fd] = flags != 0
		} else {
			ret = p.addfd(source, fd, flags != 0)
		}
		if ret >= 0 && mode&2 != 0 {
			p.replySeccomp(ret, false)
		}
		return ret
	}
	return -2
}
