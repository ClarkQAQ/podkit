package linux

import (
	"crypto/rand"
	"math/bits"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

type ringBuffer struct{ Addr, Size uint64 }

type ioRing struct {
	SQ, CQ, Flags       uint32
	CQOffset, RingBytes uint64
	Buffers             []ringBuffer
	Files               []ioRef
	Event               ioRef
	EventAsync          bool
	Issuer              int
	Pending             []asyncRequest
	k                   *Kernel
}

const (
	ringNoArray       = 1 << 16
	ringDisabled      = 1 << 6
	ringSingleIssuer  = 1 << 12
	ringDeferTaskRun  = 1 << 13
	ringArrayOffset   = 64
	ringOpcodes       = 65
	ringRegisterLast  = 38
	ringRegisterQuery = 35
	ringFeatures      = 1 | 8 | 64 | 256
	ringSetupFlags    = 8 | 16 | ringDisabled | 128 | 256 | ringSingleIssuer | ringDeferTaskRun | ringNoArray
	ringEnterFlags    = 1 | 2 | 4 | 8 | 32
	ringSQEFlags      = 1 | 16
)

func (t *task) setupRing(entries, ptr uint64) int64 {
	var p [120]byte
	if !t.Read(ptr, p[:]) || !t.writable(ptr, 120) {
		return -14
	}
	flags := le.Uint32(p[8:])
	if entries == 0 || flags & ^uint32(ringSetupFlags) != 0 || le.Uint64(p[28:]) != 0 || le.Uint32(p[36:]) != 0 {
		return -22
	}
	if entries > 32768 && flags&16 == 0 {
		return -22
	}
	if flags&ringDeferTaskRun != 0 && flags&ringSingleIssuer == 0 {
		return -22
	}
	sq := uint32(1) << bits.Len64(min(entries, 32768)-1)
	cq := sq * 2
	if flags&8 != 0 {
		cq = le.Uint32(p[4:])
		if cq < sq || cq > 65536 && flags&16 == 0 {
			return -22
		}
		cq = 1 << bits.Len32(min(cq, 65536)-1)
	}
	r := &ioRing{SQ: sq, CQ: cq, Flags: flags, k: t.Kernel, CQOffset: 64}
	if flags&ringSingleIssuer != 0 && flags&ringDisabled == 0 {
		r.Issuer = t.ID
	}
	if flags&ringNoArray == 0 {
		r.CQOffset += (uint64(sq)*4 + 63) &^ 63
	}
	r.RingBytes = memory.Up(r.CQOffset + uint64(cq)*16)
	// The same anonymous inode backs SQ, CQ and SQEs. MAP_SHARED aliases and
	// the snapshot code can therefore use the existing VFS page machinery.
	name := "/dev/shm/.uring-" + rand.Text()
	node, err := t.fs().Open(name, 0xc2, 0600)
	if err != nil {
		return errno(err)
	}
	t.fs().Remove(name, false)
	if err := node.Truncate(int64(r.RingBytes + memory.Up(uint64(sq)*64))); err != nil {
		node.Close()
		return errno(err)
	}
	f := &file{name: "anon_inode:[io_uring]", node: node, ring: r, flags: 2}
	var header [64]byte
	le.PutUint32(header[8:], sq-1)
	le.PutUint32(header[12:], sq)
	le.PutUint32(header[32:], cq-1)
	le.PutUint32(header[36:], cq)
	if _, err := node.WriteAt(header[:], 0); err != nil {
		node.Close()
		return errno(err)
	}
	clear(p[:])
	le.PutUint32(p[:], sq)
	le.PutUint32(p[4:], cq)
	le.PutUint32(p[8:], flags)
	le.PutUint32(p[20:], ringFeatures) // SINGLE_MMAP, RW_CUR_POS, POLL_32BITS, EXT_ARG
	for i, v := range []uint32{0, 4, 8, 12, 16, 20, ringArrayOffset} {
		le.PutUint32(p[40+4*i:], v)
	}
	for i, v := range []uint32{24, 28, 32, 36, 40, uint32(r.CQOffset), 44} {
		le.PutUint32(p[80+4*i:], v)
	}
	fd := t.addfd(f, 0, true)
	if fd < 0 {
		node.Close()
		return fd
	}
	t.Write(ptr, p[:])
	return fd
}

func (r *ioRing) mapOffset(off, n, flags uint64) (uint64, int64) {
	if flags&1 == 0 {
		return 0, -22
	}
	switch off {
	case 0, 0x8000000:
		if n <= r.RingBytes {
			return 0, 0
		}
	case 0x10000000:
		if n <= memory.Up(uint64(r.SQ)*64) {
			return r.RingBytes, 0
		}
	}
	return 0, -22
}

func (f *file) closeRing() {
	r := f.ring
	delete(r.k.ringWork, f)
	for i := range r.Pending {
		r.Pending[i].release()
	}
	for i := range r.Files {
		r.Files[i].drop()
	}
	r.Event.drop()
}

func (f *file) ringWord(off int64) uint32 {
	var b [4]byte
	f.node.ReadAt(b[:], off)
	return le.Uint32(b[:])
}

func (f *file) setRingWord(off int64, n uint32) {
	var b [4]byte
	le.PutUint32(b[:], n)
	f.node.WriteAt(b[:], off)
}

func (f *file) cqReady() uint32 { return f.ringWord(28) - f.ringWord(24) }

func (f *file) ringReady(events uint16) uint16 {
	var result uint16
	if events&1 != 0 && f.cqReady() != 0 {
		result |= 1
	}
	if events&4 != 0 && f.ringWord(4)-f.ringWord(0) < f.ring.SQ {
		result |= 4
	}
	return result
}

func (f *file) post(data uint64, result int64, async bool) {
	r := f.ring
	tail := f.ringWord(28)
	// Consumers can drain a mapped CQ without making a syscall.
	if tail == f.ringWord(24) {
		for _, w := range f.watchers {
			w.Last &^= 1
		}
	}
	var entry [16]byte
	le.PutUint64(entry[:], data)
	le.PutUint32(entry[8:], uint32(result))
	f.node.WriteAt(entry[:], int64(r.CQOffset+16*uint64(tail&(r.CQ-1))))
	f.setRingWord(28, tail+1)
	if r.Event.f != nil && (!r.EventAsync || async) && f.ringWord(44)&1 == 0 {
		r.Event.notify()
	}
}

func (k *Kernel) scheduleRing(f *file) {
	if f.ring.Flags&ringDeferTaskRun != 0 {
		return
	}
	if k.ringWork == nil {
		k.ringWork = make(map[*file]bool)
	}
	k.ringWork[f] = true
}

func (t *task) advanceIO() {
	for base, ctx := range t.aio[t.Space] {
		if len(ctx.Pending) != 0 {
			ctx.advance(t, base)
		}
	}
	for f := range t.ringWork {
		t.advanceRing(f)
	}
}

func (t *task) advanceRing(f *file) {
	r := f.ring
	keep := r.Pending[:0]
	for i := range r.Pending {
		req := &r.Pending[i]
		if f.cqReady() >= r.CQ {
			keep = append(keep, *req)
			continue
		}
		owner := t.tasks[req.Owner]
		if req.Owner == t.ID || req.Op == opTimeout || req.Op == opPoll {
			owner = t
		}
		res, done := int64(-125), true
		if owner != nil && !owner.Exited {
			res, done = owner.runAsync(req)
		}
		if req.Op == opTimeout && req.Offset != 0 && int32(f.ringWord(28)-uint32(req.Offset)) >= 0 {
			res, done = 0, true
		}
		if !done {
			keep = append(keep, *req)
			continue
		}
		f.post(req.Data, res, true)
		req.release()
	}
	r.Pending = keep
	if len(keep) == 0 {
		delete(t.ringWork, f)
	}
}

func ringOpSupported(op byte) bool {
	switch op {
	case opNop, opReadv, opWritev, opSync, 4, 5, opPoll, 7, opTimeout, 12, 14, opRead, opWrite:
		return true
	}
	return false
}

func (t *task) submitRing(f *file, b []byte) (int64, bool) {
	r := f.ring
	op, flags := b[0], b[1]
	fd := int(int32(le.Uint32(b[4:])))
	req := asyncRequest{Op: op, Owner: t.ID, Offset: le.Uint64(b[8:]), Addr: le.Uint64(b[16:]), Size: uint64(le.Uint32(b[24:])), Flags: le.Uint32(b[28:]), Data: le.Uint64(b[32:])}
	if !ringOpSupported(op) || flags & ^byte(ringSQEFlags) != 0 {
		return -95, true
	}
	switch op {
	case opNop:
		return 0, true
	case 7, 12, 14: // POLL_REMOVE, TIMEOUT_REMOVE, ASYNC_CANCEL
		if req.Flags != 0 {
			return -95, true
		}
		for i, p := range r.Pending {
			if p.Data != req.Addr || op == 7 && p.Op != opPoll || op == 12 && p.Op != opTimeout {
				continue
			}
			r.Pending = slices.Delete(r.Pending, i, i+1)
			f.post(p.Data, -125, true)
			p.release()
			return 0, true
		}
		return -2, true
	case opTimeout:
		if req.Flags & ^uint32(1|4|8) != 0 || req.Flags&12 == 12 {
			return -22, true
		}
		d, err := t.readTimespec(req.Addr)
		if err != 0 {
			return err, true
		}
		now := time.Since(t.started)
		if req.Flags&1 != 0 {
			if req.Flags&8 != 0 {
				d -= time.Duration(t.realtime())
			} else {
				d -= now
			}
		}
		req.Deadline = addDuration(now, max(d, 0))
		if req.Offset != 0 {
			req.Offset += uint64(f.ringWord(28))
		}
	default:
		target := t.fds[fd]
		if flags&1 != 0 {
			if fd < 0 || fd >= len(r.Files) {
				return -9, true
			}
			target = r.Files[fd].f
		}
		if target == nil {
			return -9, true
		}
		if target.ring != nil {
			return -95, true
		}
		if op == opPoll && req.Size != 0 {
			return -95, true
		}
		if op == 4 || op == 5 {
			index := int(le.Uint16(b[40:]))
			if index >= len(r.Buffers) {
				return -14, true
			}
			buf := r.Buffers[index]
			if req.Addr < buf.Addr || req.Addr-buf.Addr > buf.Size || req.Size > buf.Size-(req.Addr-buf.Addr) || t.PinnableBytes(req.Addr, req.Size) != req.Size {
				return -14, true
			}
			req.Op = opRead + op - 4
		}
		req.File.hold(target)
	}
	if res, done := t.runAsync(&req); done {
		req.release()
		return res, true
	}
	r.Pending = append(r.Pending, req)
	t.scheduleRing(f)
	return 0, false
}

func (t *task) enterRing(f *file, submit, minComplete, flags, arg, size uint64) int64 {
	r := f.ring
	if r.Flags&ringDisabled != 0 {
		return -77
	}
	if r.Issuer != 0 && r.Issuer != t.ID {
		return -17
	}
	if flags & ^uint64(ringEnterFlags) != 0 {
		return -22
	}
	// A retry uses the deadline captured before blocking. Another thread
	// can modify or unmap the extended argument while the caller sleeps.
	var wait time.Duration
	timed := !t.Until.IsZero()
	if !timed {
		var timespec uint64
		if flags&8 != 0 {
			var ext [24]byte
			if size != 24 {
				return -22
			}
			if !t.Read(arg, ext[:]) {
				return -14
			}
			arg, size, timespec = le.Uint64(ext[:]), uint64(le.Uint32(ext[8:])), le.Uint64(ext[16:])
		}
		if arg != 0 && size != 8 {
			return -22
		}
		timed = timespec != 0
		if timed {
			var err int64
			wait, err = t.readTimespec(timespec)
			if err != 0 {
				return err
			}
			if flags&32 != 0 {
				wait -= time.Since(t.started)
			}
		}
	}
	t.advanceRing(f)
	n := t.RingSubmitted
	t.RingSubmitted = 0
	if n == 0 && submit != 0 {
		head := f.ringWord(0)
		available := min(f.ringWord(4)-head, r.SQ)
		for n < min(submit, uint64(available)) {
			if f.cqReady()+uint32(len(r.Pending)) >= r.CQ {
				break
			}
			index := (head + uint32(n)) & (r.SQ - 1)
			if r.Flags&ringNoArray == 0 {
				index = f.ringWord(ringArrayOffset + int64(index)*4)
			}
			n++
			if index >= r.SQ {
				f.setRingWord(20, f.ringWord(20)+1)
				continue
			}
			var sqe [64]byte
			f.node.ReadAt(sqe[:], int64(r.RingBytes+uint64(index)*64))
			if result, done := t.submitRing(f, sqe[:]); done {
				f.post(le.Uint64(sqe[32:]), result, false)
			}
		}
		f.setRingWord(0, head+uint32(n))
		if n == 0 && available > 0 {
			return -16
		}
	}
	t.updateEdges(f)
	if flags&1 != 0 && uint64(f.cqReady()) < min(minComplete, uint64(r.CQ)) {
		if !timed || !t.timeout(wait) {
			t.RingSubmitted = n
			return t.block()
		}
		if n == 0 && f.cqReady() == 0 {
			return -62
		}
	}
	t.Until = time.Time{}
	return int64(n)
}

func (t *task) registerRing(f *file, op, arg, count uint64) int64 {
	r := f.ring
	switch op {
	case 0: // REGISTER_BUFFERS
		if r.Buffers != nil {
			return -16
		}
		if count == 0 {
			return -22
		}
		vec, err := t.vectors(arg, count)
		if err != 0 {
			return err
		}
		if uint64(len(vec)) != count {
			return -14
		}
		buffers := make([]ringBuffer, len(vec))
		for i, v := range vec {
			if !t.writable(v.addr, v.size) || t.PinnableBytes(v.addr, v.size) != v.size {
				return -14
			}
			buffers[i] = ringBuffer{v.addr, v.size}
		}
		r.Buffers = buffers
	case 1:
		if r.Buffers == nil {
			return -6
		}
		r.Buffers = nil
	case 2, 6: // REGISTER_FILES / FILES_UPDATE
		var start uint64
		if count == 0 || count > 1<<20 {
			return -22
		}
		if op == 2 {
			if r.Files != nil {
				return -16
			}
		} else {
			if r.Files == nil {
				return -6
			}
			var update [16]byte
			if !t.Read(arg, update[:]) {
				return -14
			}
			start, arg = le.Uint64(update[:]), le.Uint64(update[8:])
			if start > uint64(len(r.Files)) || count > uint64(len(r.Files))-start {
				return -22
			}
		}
		data := make([]byte, 4*count)
		if !t.Read(arg, data) {
			return -14
		}
		for i := range count {
			fd := int(int32(le.Uint32(data[4*i:])))
			if fd == -1 || op == 6 && fd == -2 {
				continue
			}
			if target := t.fds[fd]; target == nil || target.ring != nil {
				return -9
			}
		}
		if op == 2 {
			r.Files = make([]ioRef, count)
		}
		for i := range count {
			fd := int(int32(le.Uint32(data[4*i:])))
			if fd == -2 {
				continue
			}
			slot := &r.Files[start+i]
			slot.drop()
			slot.hold(t.fds[fd])
		}
		if op == 6 {
			return int64(count)
		}
	case 3:
		if r.Files == nil {
			return -6
		}
		for i := range r.Files {
			r.Files[i].drop()
		}
		r.Files = nil
	case 4, 7: // REGISTER_EVENTFD
		if r.Event.f != nil {
			return -16
		}
		if count != 1 {
			return -22
		}
		var data [4]byte
		if !t.Read(arg, data[:]) {
			return -14
		}
		ev := t.fds[int(le.Uint32(data[:]))]
		if ev == nil {
			return -9
		}
		if ev.event == nil {
			return -22
		}
		r.Event.hold(ev)
		r.EventAsync = op == 7
	case 5:
		if r.Event.f == nil {
			return -6
		}
		r.Event.drop()
	case 8: // REGISTER_PROBE
		n := min(count, ringOpcodes)
		data := make([]byte, 16+n*8)
		data[0], data[1] = ringOpcodes-1, byte(n)
		for i := range n {
			data[16+8*i] = byte(i)
			if ringOpSupported(byte(i)) {
				data[18+8*i] = 1
			}
		}
		return t.copyout(arg, data)
	case ringRegisterQuery:
		return t.queryRing(arg, uint32(count))
	case 12: // ENABLE_RINGS
		if r.Flags&ringDisabled == 0 {
			return -77
		}
		r.Flags &^= ringDisabled
		if r.Flags&ringSingleIssuer != 0 {
			r.Issuer = t.ID
		}
	default:
		return -95
	}
	return 0
}

func (t *task) registerWithoutRing(op uint32, ptr uint64, count uint32) int64 {
	switch op {
	case ringRegisterQuery:
		return t.queryRing(ptr, count)
	case 11, 31, 37: // Task restrictions, MSG_RING and BPF registration.
		return -95
	default:
		return -22
	}
}

// Query entries form a user-provided linked list. Structural faults stop
// the syscall, whereas an unsupported query only fails its own entry.
func (t *task) queryRing(ptr uint64, count uint32) int64 {
	if count != 0 {
		return -22
	}
	for i := 0; ptr != 0; i++ {
		var hdr [40]byte
		if !t.Read(ptr, hdr[:]) {
			return -14
		}
		addr, op, size := le.Uint64(hdr[8:]), le.Uint32(hdr[16:]), le.Uint32(hdr[20:])
		if size > memory.PageSize {
			return -7
		}
		buf := make([]byte, size)
		var result int32
		var written uint32
		switch {
		case op >= 4:
			result = -95
		case size == 0 || le.Uint64(hdr[24:])|le.Uint64(hdr[32:]) != 0:
			result = -22
		default:
			var data [48]byte
			if !t.Read(addr, data[:min(size, 48)]) {
				return -14
			}
			clear(data[:])
			switch op {
			case 0: // The ABI opcode range includes holes. REGISTER_PROBE reports supported requests.
				le.PutUint32(data[:], ringOpcodes)
				le.PutUint32(data[4:], ringRegisterLast)
				le.PutUint64(data[8:], ringFeatures)
				le.PutUint64(data[16:], ringSetupFlags)
				le.PutUint64(data[24:], ringEnterFlags)
				le.PutUint64(data[32:], ringSQEFlags)
				le.PutUint32(data[40:], 4)
				written = 48
			case 2:
				le.PutUint64(data[:], ringArrayOffset)
				le.PutUint64(data[8:], 64)
				written = 16
			default: // No zero-copy receive queues.
				result = -95
			}
			copy(buf, data[:written])
		}
		le.PutUint32(hdr[20:], min(size, written))
		le.PutUint32(hdr[24:], uint32(result))
		if size > 0 && !t.Write(addr, buf) || !t.Write(ptr, hdr[:]) {
			return -14
		}
		ptr = le.Uint64(hdr[:])
		if i == 999 {
			return -34
		}
	}
	return 0
}
