package linux

import (
	"math/bits"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func (f *file) pipeCapacity(set bool, size uint32) int64 {
	s := f.input
	if s == nil {
		s = f.output
	}
	if s == nil || !s.pipe {
		return -9
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if set {
		if size > 1<<31 {
			return -22
		}
		// Linux rounds to a power of two with at least one page.
		if size > 1<<20 {
			return -1
		}
		capacity := 1 << bits.Len32(max(size, 4096)-1)
		if capacity < s.buf.Len() {
			return -16
		}
		s.capacity = capacity
		s.notify()
	}
	return int64(s.capacity)
}

func (t *task) mknodat(name string, mode, dev uint32) int64 {
	switch mode & vfs.TypeMask {
	case 0:
		mode |= vfs.Regular
	case vfs.Regular, vfs.FIFO, 0140000:
	case 0020000:
		if dev != 0 {
			return -1
		}
	case vfs.Directory, 0060000:
		return -1
	default:
		return -22
	}
	if err := t.creator().CreateNode(name, mode&0177777&^t.Umask); err != nil {
		return errno(err)
	}
	t.pathEvent(name, inCreate, 0)
	return 0
}

// A blocking open succeeds even when the peer opened and closed between
// two turns of the guest scheduler. Counts track that rendezvous by inode.
type fifo struct {
	Inode                 uint64
	Readers, Writers      int
	ReadOpens, WriteOpens uint64
	pool                  map[uint64]*stream
}

func (k *Kernel) registerFIFO(s *stream) {
	if k.fifos == nil {
		k.fifos = make(map[uint64]*stream)
	}
	s.fifo.pool = k.fifos
	k.fifos[s.fifo.Inode] = s
}

func (f *file) namedPipe() *stream {
	if f.input != nil && f.input.fifo != nil {
		return f.input
	}
	if f.output != nil && f.output.fifo != nil {
		return f.output
	}
	return nil
}

func (t *task) openFIFO(f *file) int64 {
	ino := f.node.Stat().Ino
	mode := f.flags & 3
	s := t.fifos[ino]
	if mode == 1 && f.flags&nonblock != 0 && (s == nil || s.fifo.Readers == 0) {
		f.node.Close()
		return -6
	}
	if s == nil {
		s = newStream()
		s.pipe = true
		s.fifo = &fifo{Inode: ino}
		t.registerFIFO(s)
	}
	s.mu.Lock()
	q := s.fifo
	if mode != 1 {
		f.input = s
		q.Readers++
		q.ReadOpens++
		if q.Writers == 0 {
			f.fifoGen = q.WriteOpens
		}
	}
	if mode != 0 {
		f.output = s
		q.Writers++
		q.WriteOpens++
		if q.Readers == 0 {
			f.fifoGen = q.ReadOpens
		}
	}
	s.notify()
	s.mu.Unlock()
	t.opening = f
	return t.finishFIFO()
}

func (t *task) finishFIFO() int64 {
	f := t.opening
	q := f.namedPipe().fifo
	if f.flags&nonblock == 0 && (f.input == nil && q.ReadOpens == f.fifoGen || f.output == nil && q.WriteOpens == f.fifoGen) {
		return t.block()
	}
	fd := t.addfd(f, 0, f.flags&cloexec != 0)
	if fd < 0 {
		t.cancelFIFO()
	}
	t.opening = nil
	return fd
}

func (t *task) cancelFIFO() {
	if f := t.opening; f != nil {
		t.opening = nil
		f.closeFIFO()
		f.node.Close()
	}
}

func (f *file) closeFIFO() bool {
	s := f.namedPipe()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.fifo
	if f.input != nil {
		q.Readers--
	}
	if f.output != nil {
		q.Writers--
	}
	if q.Readers == 0 && q.Writers == 0 {
		delete(q.pool, q.Inode)
	}
	s.notify()
	return true
}

func (f *file) pollFIFO(s *stream, events uint16) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.fifo
	var active uint16
	if f.input != nil {
		if s.buf.Len() > 0 {
			active |= events & 1
		}
		if q.Writers == 0 && q.WriteOpens != f.fifoGen {
			active |= 16
		}
	}
	if f.output != nil {
		if s.capacity-s.buf.Len() >= 4096 {
			active |= events & 4
		}
		if q.Readers == 0 {
			active |= 8
		}
	}
	return active
}
