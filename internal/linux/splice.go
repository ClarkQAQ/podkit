package linux

import (
	"io"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func (t *task) vmsplice(f *file, ptr, count, flags uint64) int64 {
	if uint32(flags)&^15 != 0 {
		return -22
	}
	if f == nil || f.flags&0x200000 != 0 {
		return -9
	}
	vec, err := t.vectors(ptr, count)
	if err != 0 || len(vec) == 0 {
		return err
	}
	if f.input == nil && f.output == nil || f.input != nil && !f.input.pipe || f.output != nil && !f.output.pipe {
		return -9
	}
	var total int64
	saved := f.flags
	defer func() { f.flags = saved }()
	if flags&2 != 0 {
		f.flags |= nonblock
	}
	for _, v := range vec {
		size := v.size
		if f.output != nil {
			// Only the userspace-to-pipe direction pins pages.
			size = t.PinnableBytes(v.addr, size)
			if size == 0 {
				if total == 0 {
					return -14
				}
				break
			}
		}
		n := t.io(f, v.addr, size, f.output != nil, &f.offset)
		if n < 0 || t.waiting {
			if total == 0 {
				return n
			}
			t.waiting = false
			break
		}
		total += n
		if uint64(n) < v.size {
			break
		}
		f.flags |= nonblock
	}
	return total
}

func (t *task) splice(num uint64, in, out *file, src, dst, size, flags uint64) int64 {
	if num == 76 || num == 77 {
		// splice checks length before flags, tee checks flags first.
		if num == 76 && size == 0 {
			return 0
		}
		flags = uint64(uint32(flags))
		if flags&^15 != 0 {
			return -22
		}
		if size == 0 {
			return 0
		}
	}
	if in == nil || out == nil || in.flags&3 == 1 || out.flags&3 == 0 {
		return -9
	}
	if num == 285 && flags != 0 || out.flags&1024 != 0 {
		return -22
	}
	fromPipe := in.input != nil && in.input.pipe
	toPipe := out.output != nil && out.output.pipe
	switch num {
	case 71:
		if in.node == nil || fromPipe {
			return -22
		}
	case 76:
		if !fromPipe && !toPipe {
			return -22
		}
	case 77:
		if !fromPipe || !toPipe {
			return -22
		}
	case 285:
		if in.node == nil || out.node == nil || in.info().Mode&vfs.TypeMask != vfs.Regular || out.info().Mode&vfs.TypeMask != vfs.Regular {
			return -22
		}
	}
	if fromPipe && in.input == out.output {
		return -22
	}
	if src != 0 && (fromPipe || in.sock != nil) || dst != 0 && (toPipe || out.sock != nil) {
		return -29
	}
	positions := [2]int64{in.offset, out.offset}
	for i, ptr := range [2]uint64{src, dst} {
		if ptr != 0 {
			var data [8]byte
			if !t.Read(ptr, data[:]) || !t.writable(ptr, 8) {
				return -14
			}
			positions[i] = int64(le.Uint64(data[:]))
		}
		if positions[i] < 0 || int64(size) < 0 || positions[i]+int64(size) < 0 {
			return -22
		}
	}
	if num == 285 && in.info().Ino == out.info().Ino && positions[0] < positions[1]+int64(size) && positions[1] < positions[0]+int64(size) {
		return -22
	}
	if size == 0 {
		return 0
	}
	if limit, e := t.fileWriteSize(out, positions[1], size); e != 0 {
		return e
	} else {
		size = limit
	}
	size = min(size, 1<<20)
	if toPipe {
		s := out.output
		s.mu.Lock()
		closed := s.closed || s.fifo != nil && s.fifo.Readers == 0
		free := s.capacity - s.buf.Len()
		s.mu.Unlock()
		if closed {
			t.signal(13)
			return -32
		}
		if free == 0 {
			if flags&2 != 0 || out.flags&nonblock != 0 {
				return -11
			}
			return t.waitStream(s, 1)
		}
		size = min(size, uint64(free))
	}
	var buf []byte
	var n int
	var err error
	var sockFlags uint64
	if flags&2 != 0 {
		sockFlags = msgDontwait
	}
	switch {
	case fromPipe:
		buf = make([]byte, size)
		s := in.input
		s.mu.Lock()
		n = copy(buf, s.buf.Bytes())
		closed := s.closed || s.fifo != nil && s.fifo.Writers == 0
		s.mu.Unlock()
		if n == 0 && !closed {
			if flags&2 != 0 || in.flags&nonblock != 0 {
				return -11
			}
			return t.waitStream(s, 0)
		}
	case in.sock != nil:
		buf = make([]byte, size)
		msg, r := t.recvSocket(in, buf, sockFlags)
		if r <= 0 {
			return r
		}
		defer releaseRights(msg.rights)
		n = copy(buf, msg.data)
	case in.name == "/dev/zero":
		buf = make([]byte, size)
		n = len(buf)
	case in.node != nil:
		// Borrow unchanged image bytes only for synchronous destinations.
		// Queued socket messages should not retain a whole archive.
		if data := in.node.Immutable(); data != nil && out.sock == nil {
			if positions[0] >= int64(len(data)) {
				return 0
			}
			data = data[positions[0]:]
			n = min(len(data), int(size))
			buf = data[:n:n]
		} else {
			buf = make([]byte, size)
			n, err = in.node.ReadAt(buf, positions[0])
		}
	default:
		return -22
	}
	if n == 0 {
		return errno(err)
	}
	buf = buf[:n]
	switch {
	case out.sock != nil:
		r := t.sendSocket(out, message{data: buf}, nil, sockFlags)
		if r <= 0 {
			return r
		}
		n = int(r)
	case out.output != nil:
		n, err = t.writeOutput(out, buf)
	case out.name == "/dev/null":
	case out.node != nil:
		if out.seals()&sealWrites != 0 || out.seals()&sealGrow != 0 && positions[1]+int64(n) > out.node.Stat().Size {
			return -1
		}
		n, err = out.node.WriteAtAs(buf, positions[1], t.hasCapability(capSysResource))
	default:
		return -22
	}
	if n == 0 {
		if err == io.ErrClosedPipe {
			t.signal(13)
		}
		if err == syscall.EAGAIN && flags&2 == 0 && out.flags&nonblock == 0 {
			return t.block()
		}
		return errno(err)
	}
	// Consume only bytes accepted by the destination. tee leaves the source intact.
	if fromPipe && num != 77 {
		in.input.mu.Lock()
		in.input.buf.Next(n)
		in.input.changed()
		in.input.mu.Unlock()
		t.updateEdges(in)
	}
	if toPipe {
		t.updateEdges(out)
	}
	for i, f := range [2]*file{in, out} {
		if f.node == nil || f.input != nil || f.output != nil {
			continue
		}
		v := positions[i] + int64(n)
		if ptr := ([2]uint64{src, dst})[i]; ptr != 0 {
			t.Put64(ptr, uint64(v))
		} else {
			f.offset = v
		}
		if len(t.notifiers) != 0 {
			t.pathEvent(f.node.Path(), [2]uint32{inAccess, inModify}[i], 0)
		}
	}
	return int64(n)
}
