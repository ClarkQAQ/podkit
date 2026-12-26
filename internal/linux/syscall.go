package linux

import (
	"crypto/rand"
	"io"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const resume int64 = -1 << 63

func sortedPages(s *memory.Space) []uint64 {
	pages := make([]uint64, 0, s.CommittedPages())
	for a := range s.AllPages {
		pages = append(pages, a)
	}
	for _, r := range s.Reserved {
		if r.Prot != 0 {
			for a := r.Start; a < r.End; a += memory.PageSize {
				pages = append(pages, a)
			}
		}
	}
	slices.Sort(pages)
	return pages
}
func (t *task) copyout(ptr uint64, b []byte) int64 {
	if !t.Write(ptr, b) {
		return -14
	}
	return 0
}
func (t *task) words(ptr uint64, v ...uint64) int64 {
	for i, n := range v {
		if !t.Put64(ptr+uint64(i)*8, n) {
			return -14
		}
	}
	return 0
}
func (t *task) strings(ptr uint64) (s []string, ok bool) {
	for ptr != 0 {
		var b [8]byte
		if !t.Read(ptr, b[:]) {
			return nil, false
		}
		at := le.Uint64(b[:])
		if at == 0 {
			break
		}
		v, valid := t.String(at)
		if !valid {
			return nil, false
		}
		s = append(s, v)
		ptr += 8
	}
	return s, true
}
func (t *task) duration(ptr uint64) time.Duration {
	return time.Duration(t.Uint64(ptr))*time.Second + time.Duration(t.Uint64(ptr+8))
}
func (t *task) timeout(d time.Duration) bool {
	if t.Until.IsZero() {
		t.Until = time.Now().Add(d)
	}
	if time.Now().Before(t.Until) {
		return false
	}
	t.Until = time.Time{}
	return true
}
func (t *task) ioctl(f *file, req, ptr uint64) int64 {
	if f == nil {
		return -9
	}
	if req == 0x8942 && f.sock != nil { // SIOCGIFTXQLEN
		return t.getTxQueueLen(ptr)
	}
	if req == 0x5421 { // FIONBIO changes the shared open file description.
		var value [4]byte
		if !t.Read(ptr, value[:]) {
			return -14
		}
		f.flags &^= nonblock
		if le.Uint32(value[:]) != 0 {
			f.flags |= nonblock
		}
		return 0
	}
	if f.dev != nil {
		v, err := f.dev.Ioctl(t.ctx, t, req, ptr)
		if err == nil {
			return v
		}
		n := errno(err)
		if n == -11 && f.flags&2048 == 0 {
			return t.block()
		}
		return n
	}
	if f.disk != nil {
		switch req {
		case 0x80081272:
			return t.words(ptr, uint64(f.disk.Size()))
		case 0x1260:
			return t.words(ptr, uint64(f.disk.Size()/512))
		case 0x1268:
			if !t.Put32(ptr, 512) {
				return -14
			}
			return 0
		}
	}
	if req == 0x541b {
		n := int(f.info().Size - f.offset)
		if f.sock != nil {
			n = f.sock.available()
		}
		if f.input != nil {
			f.input.mu.Lock()
			n = f.input.buf.Len()
			f.input.mu.Unlock()
		}
		if !t.Put32(ptr, uint32(max(0, n))) {
			return -14
		}
		return 0
	}
	term := t.Terminal
	if f.pt != nil {
		term = f.pt
	}
	if !f.tty || term == nil {
		return -25
	}
	switch req {
	case 0x80045430:
		if !f.master {
			return -25
		}
		if !t.Put32(ptr, uint32(-term.ID-1)) {
			return -14
		}
		return 0
	case 0x40045431:
		if !f.master {
			return -25
		}
		return 0
	case 0x540e:
		t.Terminal = term
		term.Foreground = t.Group
		t.Cmd.PTY = true
		return 0
	case 0x5401:
		return t.copyout(ptr, term.Attr[:])
	case 0x5402, 0x5403, 0x5404:
		if !t.Read(ptr, term.Attr[:]) {
			return -14
		}
		return 0
	case 0x5422:
		return 0
	case 0x540f:
		if !t.Put32(ptr, uint32(term.Foreground)) {
			return -14
		}
		return 0
	case 0x5410:
		var v [4]byte
		if !t.Read(ptr, v[:]) {
			return -14
		}
		term.Foreground = int(le.Uint32(v[:]))
		return 0
	case 0x5413:
		return t.words(ptr, uint64(term.Rows)|uint64(term.Cols)<<16)
	case 0x5414:
		v := t.Uint64(ptr)
		if f.pt != nil {
			term.Rows = uint16(v)
			term.Cols = uint16(v >> 16)
			if fg := t.tasks[term.Foreground]; fg != nil {
				fg.signal(28)
			}
		} else {
			t.resize(uint16(v>>16), uint16(v))
		}
		return 0
	}
	return -25
}
func (t *task) ready(fd int, events uint16) uint16 {
	f := t.fds[fd]
	if f == nil {
		return 32
	}
	if f.sock != nil {
		return f.sock.poll(events)
	}
	if f.dev != nil {
		return f.dev.Poll() & (events | 24)
	}
	if f.event != nil {
		if f.event.Value == 0 {
			return events & 4
		}
		return events & 5
	}
	if f.timer != nil || f.signals != nil {
		if t.notificationReady(f) {
			return events & 1
		}
		return 0
	}
	r := events & 4
	if f.output != nil && f.output.pipe {
		f.output.mu.Lock()
		defer f.output.mu.Unlock()
		if f.output.closed {
			return 8
		}
		if pipeSize-f.output.buf.Len() < 4096 {
			return 0
		}
		return r
	}
	if f.input == nil {
		return r | events&1
	}
	f.input.mu.Lock()
	if f.input.buf.Len() > 0 {
		r |= events & 1
	}
	if f.input.closed {
		r |= 16
	}
	f.input.mu.Unlock()
	return r
}
func (t *task) poll(num, a, b, c, d, e uint64) int64 {
	var count int64
	var timeout uint64
	if num == 73 {
		timeout = c
		for i := range b {
			p := a + i*8
			var x [8]byte
			if !t.Read(p, x[:]) {
				return -14
			}
			var r uint16
			if fd := int32(le.Uint32(x[:])); fd >= 0 {
				r = t.ready(int(fd), le.Uint16(x[4:]))
			}
			if r != 0 {
				count++
			}
			le.PutUint16(x[6:], r)
			t.Write(p, x[:])
		}
	} else {
		timeout = e
		var sets [3][]byte
		for i, ptr := range []uint64{b, c, d} {
			if ptr == 0 {
				continue
			}
			if a > 1<<20 {
				return -22
			}
			x := make([]byte, (a+7)/8)
			sets[i] = x
			if !t.Read(ptr, x) {
				return -14
			}
			for fd := range a {
				mask := byte(1 << (fd & 7))
				if x[fd/8]&mask == 0 {
					continue
				}
				r := t.ready(int(fd), []uint16{1, 4, 2}[i])
				if r == 32 {
					return -9
				}
				if r == 0 {
					x[fd/8] &^= mask
				} else {
					count++
				}
			}
		}
		if count > 0 || timeout != 0 && t.timeout(t.duration(timeout)) {
			for i, ptr := range []uint64{b, c, d} {
				if ptr != 0 {
					t.Write(ptr, sets[i])
				}
			}
			t.Until = time.Time{}
			return count
		}
		return t.block()
	}
	if count == 0 && (timeout == 0 || !t.timeout(t.duration(timeout))) {
		return t.block()
	}
	t.Until = time.Time{}
	return count
}
func (t *task) mmap(addr, n, prot, flags, fd, off uint64) int64 {
	if n == 0 || n >= memory.Limit || off&memory.Mask != 0 {
		return -22
	}
	fixed := flags&16 != 0
	if flags&0x100000 != 0 {
		if !t.Free(addr, n) {
			return -17
		}
		fixed = true
	}
	if !fixed && (addr == 0 || !t.Free(memory.Down(addr), n)) {
		addr = t.Alloc(n)
	} else if !fixed {
		addr = memory.Down(addr)
	}
	if addr&memory.Mask != 0 {
		return -22
	}
	f := t.fds[int(fd)]
	if flags&32 == 0 && (f == nil || f.node == nil) {
		return -9
	}
	if flags&32 == 0 && flags&1 != 0 && prot&2 != 0 {
		if f.flags&3 == 0 {
			return -13
		}
		if f.seals&8 != 0 {
			return -1
		}
	}
	if addr == 0 {
		return -12
	}
	// Shared anonymous mappings need a common backing object across fork,
	// even if neither process can access the pages before mprotect.
	if flags&(32|1) == 32 {
		if prot == 0 && t.Reserve(addr, n) {
			return int64(addr)
		}
		if !t.MapAnonymous(addr, n, uint8(prot)) {
			return -12
		}
		return int64(addr)
	}
	if flags&(32|1) == 0 {
		if data := f.node.Immutable(); off < uint64(len(data)) {
			if !t.MapImage(addr, n, uint8(prot), data[off:]) {
				return -12
			}
			return int64(addr)
		}
	}
	if !t.Map(addr, n, uint8(prot), flags&1 != 0) {
		return -12
	}
	if flags&32 == 0 {
		for i := uint64(0); i < n; i += memory.PageSize {
			p := t.PageAt(addr + i)
			if p.Shared {
				if page, err := f.node.SharedPage(int64(off + i)); err == nil {
					p.Data = page
					continue
				}
			}
			p.Data = new([4096]byte)
			_, err := f.node.ReadAt(p.Data[:], int64(off+i))
			if err != nil && err != io.EOF {
				t.Unmap(addr, n)
				return errno(err)
			}
		}
	}
	return int64(addr)
}
func (t *task) remap(a, b, c, d, e uint64) int64 {
	if a&4095 != 0 || b == 0 || c == 0 || !memory.Valid(a, b) || c >= memory.Limit {
		return -22
	}
	b = memory.Up(b)
	c = memory.Up(c)
	prot, shared, ok := t.Mapping(a)
	if !ok {
		return -14
	}
	mapRange := func(addr, n uint64) bool {
		if p := t.PageAt(a); p == nil || p.Anonymous() {
			return t.MapAnonymous(addr, n, prot)
		}
		return t.Map(addr, n, prot, shared)
	}
	if d&2 == 0 {
		if c <= b {
			t.Unmap(a+c, b-c)
			return int64(a)
		}
		if t.Free(a+b, c-b) && mapRange(a+b, c-b) {
			return int64(a)
		}
		if d&1 == 0 {
			return -12
		}
		e = t.Alloc(c)
	}
	if e < a+b && a < e+c {
		return -22
	}
	if e == 0 || !mapRange(e, c) {
		return -12
	}
	t.Move(a, min(b, c), e)
	t.Unmap(a, b)
	return int64(e)
}
func (t *task) wait(pid int32, status, flags uint64) int64 {
	found := false
	for id, c := range t.tasks {
		if c.Parent != t.ID || c.Group != id || pid > 0 && id != int(pid) {
			continue
		}
		found = true
		if !c.Exited {
			continue
		}
		v := c.ExitCode << 8
		if c.Signal != 0 {
			v = c.Signal
		}
		if status != 0 && !t.Put32(status, uint32(v)) {
			return -14
		}
		delete(t.tasks, id)
		return int64(id)
	}
	if !found {
		return -10
	}
	if flags&1 != 0 {
		return 0
	}
	return t.block()
}
func (t *task) syscall(num uint64, args [6]uint64) int64 {
	a, b, c, d, e, g := args[0], args[1], args[2], args[3], args[4], args[5]
	fd := int(a)
	f := t.fds[fd]
	switch num {
	case 17:
		if b <= uint64(len(t.Dir)) {
			return -34
		}
		if !t.Write(a, []byte(t.Dir+"\x00")) {
			return -14
		}
		return int64(len(t.Dir) + 1)
	case 19:
		return t.addfd(&file{flags: int(b) | 2, event: &event{Value: uint64(uint32(a)), Semaphore: b&1 != 0}}, 0, b&0x80000 != 0)
	case 20:
		return t.addfd(&file{watches: map[int]watch{}}, 0, a&0x80000 != 0)
	case 21, 22, 441:
		return t.epoll(num, f, b, c, d, e)
	case 23, 24, 25:
		if f == nil {
			return -9
		}
		if num == 23 {
			return t.addfd(f, 0, false)
		}
		if num == 24 {
			if a == b || int32(b) < 0 {
				return -22
			}
			t.closefd(int(b))
			return t.addfd(f, int(b), c&0x80000 != 0)
		}
		switch b {
		case 1033:
			if !f.memoryFile || c&^15 != 0 {
				return -22
			}
			if f.seals&1 != 0 {
				return -1
			}
			f.seals |= c
			return 0
		case 1034:
			if !f.memoryFile {
				return -22
			}
			return int64(f.seals)
		case 0, 1030:
			return t.addfd(f, int(c), b == 1030)
		case 1:
			if t.clo[fd] {
				return 1
			}
			return 0
		case 2:
			t.clo[fd] = c&1 != 0
			return 0
		case 3:
			return int64(f.flags &^ 0x80000)
		case 4:
			f.flags = f.flags&3 | int(c)&^3
			return 0
		case 5:
			if !t.Write(c, []byte{2, 0}) {
				return -14
			}
			return 0
		case 6, 7:
			return 0
		}
		return -22
	case 29:
		return t.ioctl(f, b, c)
	case 32:
		if f == nil || f.node == nil {
			return -9
		}
		if b == 8 {
			f.lock = 0
			return 0
		}
		if b&3 != 1 && b&3 != 2 {
			return -22
		}
		for _, task := range t.tasks {
			for _, other := range task.fds {
				if other != f && other.lock != 0 && (b&2 != 0 || other.lock == 2) && other.node.Stat().Ino == f.node.Stat().Ino {
					if b&4 != 0 {
						return -11
					}
					return t.block()
				}
			}
		}
		f.lock = b & 3
		return 0
	case 34:
		return errno(t.FS.Mkdir(t.at(a, b), uint32(c)&^t.Umask))
	case 35:
		return errno(t.FS.Remove(t.at(a, b), c&512 != 0))
	case 36:
		s, ok := t.String(a)
		if !ok {
			return -14
		}
		return errno(t.FS.Symlink(s, t.at(b, c)))
	case 37:
		return errno(t.FS.Link(t.at(a, b), t.at(c, d)))
	case 38, 276:
		return errno(t.FS.Rename(t.at(a, b), t.at(c, d)))
	case 43, 44:
		v := make([]byte, 120)
		for i, x := range []uint64{0x01021994, 4096, t.MaxPages, t.MaxPages - t.CommittedPages(), t.MaxPages - t.CommittedPages(), 1 << 20, 1 << 19, 1, 255, 4096} {
			le.PutUint64(v[i*8:], x)
		}
		return t.copyout(b, v)
	case 47:
		return f.allocate(b, c, d)
	case 45, 46, 48, 49, 50, 52, 53, 54, 55, 88, 439:
		var n *vfs.Node
		var err error
		switch num {
		case 46, 50, 52, 55:
			if f == nil || f.node == nil {
				return -9
			}
			n = f.node
		case 45, 49:
			n, err = t.FS.Lookup(t.at(0xffffff9c, a), true)
		default:
			if b == 0 && f != nil {
				n = f.node
			} else {
				name := t.at(a, b)
				if num == 48 || num == 439 {
					if entry, ok := t.lookupProc(name); ok {
						if c&1 != 0 && entry.mode&0111 == 0 {
							return -13
						}
						return 0
					}
					if t.virtual(name) != nil {
						return 0
					}
				}
				n, err = t.FS.Lookup(name, !(num == 54 && e&256 != 0 || num == 88 && d&256 != 0))
			}
		}
		if err != nil {
			return errno(err)
		}
		if n == nil {
			return -9
		}
		switch num {
		case 46:
			return f.resize(int64(b))
		case 45:
			return errno(n.Truncate(int64(b)))
		case 48, 439:
			if c&1 != 0 && n.Stat().Mode&0111 == 0 {
				return -13
			}
			return 0
		case 49, 50:
			if !n.IsDir() {
				return -20
			}
			t.Dir = n.Path()
			return 0
		case 52:
			return errno(n.Chmod(uint32(b)))
		case 53:
			return errno(n.Chmod(uint32(c)))
		case 54:
			return errno(n.Chown(int(int32(c)), int(int32(d))))
		case 55:
			return errno(n.Chown(int(int32(b)), int(int32(c))))
		case 88:
			now := time.Now().UnixNano()
			times := [2]int64{now, now}
			if c != 0 {
				for i := range 2 {
					p := c + uint64(i*16)
					switch t.Uint64(p + 8) {
					case 0x3fffffff:
					case 0x3ffffffe:
						times[i] = []int64{n.Stat().Atime, n.Stat().Mtime}[i]
					default:
						times[i] = int64(t.duration(p))
					}
				}
			}
			return errno(n.Chtimes(times[0], times[1]))
		}
	case 56:
		return t.open(t.at(a, b), int(c), uint32(d))
	case 57:
		return t.closefd(fd)
	case 59:
		s := newStream()
		s.pipe = true
		r := t.addfd(&file{input: s, flags: int(b) & 2048}, 0, b&0x80000 != 0)
		w := t.addfd(&file{output: s, flags: 1 | int(b)&2048}, 0, b&0x80000 != 0)
		if !t.Put64(a, uint64(r)|uint64(w)<<32) {
			t.closefd(int(r))
			t.closefd(int(w))
			return -14
		}
		return 0
	case 61:
		return t.dirents(f, b, c)
	case 62:
		if f == nil {
			return -9
		}
		if f.input != nil || f.output != nil {
			return -29
		}
		off := int64(b)
		switch c {
		case 0:
		case 1:
			off += f.offset
		case 2:
			off += f.info().Size
		case 3:
			if off >= f.info().Size {
				return -6
			}
		case 4:
			off = f.info().Size
		default:
			return -22
		}
		if off < 0 {
			return -22
		}
		// Monitors may rewind the same procfs or sysfs file for each sample.
		if off == 0 && f.data != nil {
			if data := t.virtual(f.name); data != nil {
				f.data = data
			}
		}
		f.offset = off
		return off
	case 63, 64, 65, 66, 67, 68, 69, 70:
		return t.transfer(num, f, b, c, d)
	case 286, 287: // preadv2, pwritev2
		if g&^uint64(0x20) != 0 {
			return -95
		}
		op := 69 + num - 286
		if int64(d) == -1 {
			op -= 4
		}
		return t.transfer(op, f, b, c, d)
	case 71:
		return t.sendfile(f, t.fds[int(b)], c, d)
	case 72, 73:
		return t.poll(num, a, b, c, d, e)
	case 74:
		return t.signalfd(a, b, c, d)
	case 78:
		name := t.at(a, b)
		var target string
		var err error
		if entry, ok := t.lookupProc(name); ok {
			if entry.link == "" && entry.fd == nil {
				return -22
			}
			target = entry.link
		} else {
			target, err = t.FS.Readlink(name)
		}
		if err != nil {
			return errno(err)
		}
		n := min(uint64(len(target)), d)
		if !t.Write(c, []byte(target[:n])) {
			return -14
		}
		return int64(n)
	case 79, 80, 291:
		ptr, flags := c, d
		if num == 80 {
			ptr = b
		}
		if num == 291 {
			ptr = e
			flags = c
		}
		var raw string
		if num != 80 && b != 0 {
			var valid bool
			raw, valid = t.String(b)
			if !valid {
				return -14
			}
		}
		if num == 80 || flags&4096 != 0 && raw == "" && int32(a) != -100 {
			if f == nil {
				return -9
			}
			if entry, ok := t.lookupProc(f.name); ok {
				return t.stat(ptr, entry.info(f.flags&0x8000 == 0), num == 291)
			}
			return t.stat(ptr, f.info(), num == 291)
		}
		name := t.at(a, b)
		if raw == "" && flags&4096 != 0 && int32(a) == -100 {
			name = t.Dir
		}
		if entry, ok := t.lookupProc(name); ok {
			if flags&256 != 0 || entry.mode&vfs.TypeMask != vfs.Symlink {
				return t.stat(ptr, entry.info(flags&256 == 0), num == 291)
			}
			if entry.fd != nil {
				return t.stat(ptr, entry.fd.info(), num == 291)
			}
			name = entry.link
		}
		if data := t.virtual(name); data != nil {
			return t.stat(ptr, (&file{data: data}).info(), num == 291)
		}
		n, err := t.FS.Lookup(name, flags&256 == 0)
		if err != nil {
			return errno(err)
		}
		return t.stat(ptr, n.Stat(), num == 291)
	case 81, 267:
		return errno(t.FS.Sync())
	case 82, 83:
		if f != nil && f.disk != nil {
			return errno(f.disk.Sync())
		}
		if f == nil || f.node == nil {
			return -9
		}
		return errno(f.node.Sync())
	case 85:
		return t.timerfdCreate(a, b)
	case 86, 87:
		if f == nil {
			return -9
		}
		if f.timer == nil {
			return -22
		}
		if num == 87 {
			return t.getTimer(f.timer, b, time.Nanosecond)
		}
		return t.timerfdSettime(f, b, c, d)
	case 90, 91:
		return t.capabilities(num, a, b)
	case 93, 94:
		if num == 94 {
			for _, other := range t.tasks {
				if other.Group == t.Group && other != t {
					other.exit(int(a&255), 0, nil)
				}
			}
		}
		t.exit(int(a&255), 0, nil)
		return 0
	case 96:
		t.ClearTID = a
		return int64(t.ID)
	case 98:
		return t.futex(a, b, c, d, g)
	case 133:
		return t.block()
	case 132:
		old := t.AltStack
		if a != 0 {
			t.AltStack = [3]uint64{t.Uint64(a), t.Uint64(a+8) & 0xffffffff, t.Uint64(a + 16)}
		}
		if b != 0 {
			return t.words(b, old[:]...)
		}
		return 0
	case 136:
		return t.words(a, t.Pending)
	case 139:
		return t.sigreturn()
	case 99, 124, 227:
		return 0
	case 101, 115:
		delay := t.duration(a)
		if num == 115 {
			delay = t.duration(c)
			if b&1 != 0 {
				if a == 0 {
					delay -= time.Duration(time.Now().UnixNano())
				} else {
					delay -= time.Since(t.started)
				}
			}
		}
		if t.timeout(delay) {
			return 0
		}
		return t.block()
	case 102, 103: // getitimer, setitimer
		if int32(a) != 0 { // ITIMER_REAL
			return -22
		}
		if num == 102 {
			return t.getTimer(t.realTimer(), b, time.Microsecond)
		}
		return t.setitimer(b, c)
	case 113, 114, 169:
		ns := time.Now().UnixNano()
		if num == 113 && a != 0 && a != 5 {
			ns = time.Since(t.started).Nanoseconds()
		}
		if num == 114 {
			ns = 1
		}
		if num == 169 {
			if a == 0 {
				return 0
			}
			return t.words(a, uint64(ns/1e9), uint64(ns%1e9)/1000)
		}
		return t.words(b, uint64(ns/1e9), uint64(ns%1e9))
	case 118, 119, 120, 121, 122, 123:
		return t.scheduler(num, a, b, c)
	case 125, 126:
		switch a {
		case 1, 2:
			if num == 125 {
				return 99
			}
			return 1
		case 0, 3, 5, 6:
			return 0
		}
		return -22
	case 129, 130, 131:
		if num == 131 {
			a, b = b, c
		}
		id := int(int32(a))
		if id < 0 {
			id = -id
		}
		if id == 0 {
			id = t.Group
		}
		other := t.tasks[id]
		if other == nil {
			return -3
		}
		if b > 64 {
			return -22
		}
		info := signalInfo{PID: uint32(t.Group), UID: t.UID}
		if num != 129 {
			info.Code = -6 // SI_TKILL
		}
		other.queueSignal(int(b), info)
		return 0
	case 134:
		if a == 0 || a > 64 {
			return -22
		}
		old := t.Actions[a]
		if b != 0 {
			for i := range 4 {
				t.Actions[a][i] = t.Uint64(b + uint64(i*8))
			}
		}
		if c != 0 {
			return t.words(c, old[:]...)
		}
		return 0
	case 135:
		old := t.Mask
		if b != 0 {
			mask := t.Uint64(b)
			switch a {
			case 0:
				t.Mask |= mask
			case 1:
				t.Mask &^= mask
			case 2:
				t.Mask = mask
			default:
				return -22
			}
		}
		if c != 0 {
			return t.words(c, old)
		}
		return 0
	case 140, 141:
		if a != 0 {
			return -22
		}
		target := t
		if b != 0 {
			target = t.tasks[int(b)]
			if target == nil {
				return -3
			}
		}
		if num == 141 {
			return 20 - int64(target.Nice)
		}
		target.Nice = min(19, max(-20, int32(c)))
		return 0
	case 143, 144:
		t.GID = uint32(a)
		return 0
	case 145, 146:
		t.UID = uint32(a)
		return 0
	case 147, 149:
		if int32(b) >= 0 {
			if num == 147 {
				t.UID = uint32(b)
			} else {
				t.GID = uint32(b)
			}
		}
		return 0
	case 148, 150:
		id := t.UID
		if num == 150 {
			id = t.GID
		}
		if !t.Put32(a, id) || !t.Put32(b, id) || !t.Put32(c, id) {
			return -14
		}
		return 0
	case 154, 159:
		return 0
	case 157:
		t.Terminal = nil
		t.Cmd.PTY = false
		return int64(t.Group)
	case 155, 156:
		return int64(t.Group)
	case 158:
		if a != 0 && !t.Put32(b, t.GID) {
			return -14
		}
		return 1
	case 160:
		const width = UTSNameLen + 1
		fields := [...]string{"Linux", t.Hostname, "6.12.0", "#1 SMP", "aarch64", "(none)"}
		data := make([]byte, len(fields)*width)
		for i, s := range fields {
			copy(data[i*width:i*width+UTSNameLen], s)
		}
		return t.copyout(a, data)
	case 163, 261:
		resource, ptr := a, b
		if num == 261 {
			resource, ptr = b, d
		}
		if ptr == 0 {
			return 0
		}
		v := ^uint64(0)
		switch resource {
		case 3:
			v = 8388608
		case 6, 7:
			v = 65536
		}
		return t.words(ptr, v, v)
	case 165:
		return t.copyout(b, make([]byte, 144))
	case 166:
		old := t.Umask
		t.Umask = uint32(a) & 0777
		return int64(old)
	case 167:
		switch a {
		case 4:
			return 0
		case 7: // PR_GET_KEEPCAPS
			if t.KeepCaps {
				return 1
			}
			return 0
		case 8: // PR_SET_KEEPCAPS
			if b > 1 {
				return -22
			}
			t.KeepCaps = b == 1
			return 0
		case 15:
			var name [16]byte
			for i := range 15 {
				if !t.Read(b+uint64(i), name[i:i+1]) {
					return -14
				}
				if name[i] == 0 {
					break
				}
			}
			t.Comm = name
			return 0
		case 16:
			return t.copyout(b, t.Comm[:])
		case 23: // PR_CAPBSET_READ
			if b > 40 {
				return -22
			}
			return 0
		case 38, 39: // PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS
			if c|d|e != 0 || a == 38 && b != 1 || a == 39 && b != 0 {
				return -22
			}
			if a == 38 {
				t.NoNewPrivs = true
			} else if t.NoNewPrivs {
				return 1
			}
			return 0
		}
		return -22
	case 172:
		return int64(t.Group)
	case 173:
		return int64(t.Parent)
	case 174, 175:
		return int64(t.UID)
	case 176, 177:
		return int64(t.GID)
	case 178:
		return int64(t.ID)
	case 179:
		data := make([]byte, 112)
		le.PutUint64(data, uint64(time.Since(t.started)/time.Second))
		for i, load := range t.usage.Load {
			le.PutUint64(data[8+i*8:], uint64(load*65536))
		}
		le.PutUint64(data[32:], t.MaxPages)
		le.PutUint64(data[40:], t.MaxPages-t.CommittedPages())
		le.PutUint16(data[80:], uint16(len(t.tasks)))
		le.PutUint32(data[104:], 4096)
		return t.copyout(a, data)
	case 213:
		if f == nil {
			return -9
		}
		return 0
	case 214:
		if a >= t.Heap && a < memory.Limit {
			lo, hi := memory.Up(t.Brk), memory.Up(a)
			if hi > lo {
				if !t.Free(lo, hi-lo) || !t.MapAnonymous(lo, hi-lo, 3) {
					return int64(t.Brk)
				}
			} else {
				t.Unmap(hi, lo-hi)
			}
			t.Brk = a
		}
		return int64(t.Brk)
	case 215:
		if a&4095 != 0 || b == 0 || !memory.Valid(a, b) {
			return -22
		}
		t.Unmap(a, b)
		return 0
	case 216:
		return t.remap(a, b, c, d, e)
	case 220:
		return t.clone(a, b, c, d, e)
	case 221, 281:
		at := uint64(0xffffff9c)
		if num == 281 {
			at, a, b, c = a, b, c, d
		}
		argv, ok := t.strings(b)
		if !ok {
			return -14
		}
		env, ok := t.strings(c)
		if !ok {
			return -14
		}
		if err := t.exec(t.at(at, a), argv, env); err != nil {
			return errno(err)
		}
		return resume
	case 222:
		return t.mmap(a, b, c, d, e, g)
	case 223:
		if f == nil {
			return -9
		}
		return 0
	case 226:
		if !t.Protect(a, b, uint8(c)) {
			return -12
		}
		return 0
	case 232: // mincore
		if a&memory.Mask != 0 {
			return -22
		}
		if !memory.Valid(a, b) {
			return -12
		}
		for i := uint64(0); i < b; i += memory.PageSize {
			var resident [1]byte
			if p := t.PageAt(a + i); p != nil {
				if p.Data != nil {
					resident[0] = 1
				}
			} else if t.Free(a+i, memory.PageSize) {
				return -12
			}
			if !t.Write(c+i/memory.PageSize, resident[:]) {
				return -14
			}
		}
		return 0
	case 233: // madvise
		if c != 4 { // MADV_DONTNEED
			return 0
		}
		if a&memory.Mask != 0 || int64(b) < 0 {
			return -22
		}
		if b != 0 && !t.Discard(a, b) {
			return -12
		}
		return 0
	case 260:
		return t.wait(int32(a), b, c)
	case 283:
		// The scheduler serializes guest execution at syscall boundaries.
		switch a {
		case 0:
			return 1 | 8 | 16
		case 1, 8, 16:
			return 0
		}
		return -22
	case 279:
		name := "/dev/shm/.memfd-" + rand.Text()
		fd := t.open(name, 0xc2, 0600)
		if fd < 0 {
			return fd
		}
		t.FS.Remove(name, false)
		t.fds[int(fd)].memoryFile = true
		if b&2 == 0 {
			t.fds[int(fd)].seals = 1
		}
		t.clo[int(fd)] = b&1 != 0
		return fd
	case 278:
		data := make([]byte, min(b, 1<<20))
		rand.Read(data)
		if !t.Write(a, data) {
			return -14
		}
		return int64(len(data))
	case 436:
		for fd := range t.fds {
			if uint64(fd) >= a && uint64(fd) <= b {
				if c&4 != 0 {
					t.clo[fd] = true
				} else {
					t.closefd(fd)
				}
			}
		}
		return 0
	}
	return t.socketcall(num, args)
}
