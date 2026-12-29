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
		if r.Committed() {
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
	if f == nil || f.flags&0x200000 != 0 {
		return -9
	}
	if !f.landlockIoctl(req) {
		return -13
	}
	if f.perf != nil {
		return t.perfIOCTL(f.perf, req, ptr)
	}
	if f.hungup {
		return -5
	}
	if f.ns.ID != 0 {
		switch req {
		case 0xb703:
			return int64(f.ns.Type)
		case 0x8008b70d:
			return t.words(ptr, f.ns.ID)
		}
	}
	if req == 0x80086601 || req == 0x40086602 {
		return t.fileFlags(f, req == 0x40086602, ptr)
	}
	if f.sock != nil && req >= 0x8910 && req <= 0x8970 {
		return t.interfaceIoctl(req, ptr)
	}
	if req == 0x5421 || req == 0x5452 && f.sock != nil { // FIONBIO, FIOASYNC
		var value [4]byte
		if !t.Read(ptr, value[:]) {
			return -14
		}
		if req == 0x5452 {
			t.setSocketAsync(f.sock, le.Uint32(value[:]) != 0)
			return 0
		}
		f.flags &^= nonblock
		if le.Uint32(value[:]) != 0 {
			f.flags |= nonblock
		}
		return 0
	}
	if f.listener != 0 {
		defer t.updateEdges(f)
		return t.listenerIOCTL(f.listener, req, ptr)
	}
	if f.uffd != nil {
		defer t.updateEdges(f)
		return t.faultIOCTL(f.uffd, req, ptr)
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
		if f.notify != nil {
			n = f.notify.Bytes
		}
		if f.sock != nil {
			n = f.sock.available()
		}
		if f.input != nil {
			f.input.mu.Lock()
			n = f.input.buf.Len()
			if f.input.source != nil && !f.input.closed {
				n += stdinAvailable(f.input.source)
			}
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
		term.Foreground = t.pgid()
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
			t.signalForeground(term, 28)
		} else {
			t.resize(uint16(v>>16), uint16(v))
		}
		return 0
	}
	return -25
}
func (t *task) ready(fd int, events uint16) uint16 {
	return t.readyFile(t.fds[fd], events)
}

func (t *task) readyFile(f *file, events uint16) uint16 {
	if f == nil {
		return 32
	}
	if f.listener != 0 {
		return t.listenerReady(f.listener, events)
	}
	if u := f.uffd; u != nil {
		if !u.initialized || f.flags&nonblock == 0 {
			return 8
		}
		if u.pending() {
			return events & 1
		}
		return 0
	}
	if f.bpf != nil {
		return 8
	}
	if e := f.perf; e != nil {
		if p := t.tasks[e.PID]; e.PID != -1 && (p == nil || p.Exited) && len(e.Children) == 0 {
			return 16
		}
		return 0
	}
	if f.hungup {
		return events&5 | 24
	}
	if f.ring != nil {
		return f.ringReady(events)
	}
	if f.pidfd != 0 {
		p := t.tasks[f.pidfd]
		if p == nil {
			return events&1 | 16
		}
		if p.Exited {
			return events & 1
		}
		return 0
	}
	if f.mq != nil {
		return f.mq.ready(events)
	}
	if f.notify != nil {
		if f.notify.Bytes > 0 {
			return events & 1
		}
		return 0
	}
	if f.watches != nil {
		if t.epollReady(f) {
			return events & 1
		}
		return 0
	}
	if f.sock != nil {
		return f.sock.poll(events)
	}
	if f.dev != nil {
		return f.dev.Poll() & (events | 24)
	}
	if f.event != nil {
		return events & f.event.ready()
	}
	if f.timer != nil || f.signals != nil {
		if t.notificationReady(f) {
			return events & 1
		}
		return 0
	}
	if s := f.namedPipe(); s != nil {
		return f.pollFIFO(s, events)
	}
	r := events & 4
	if f.output != nil && f.output.pipe {
		f.output.mu.Lock()
		defer f.output.mu.Unlock()
		if f.output.closed {
			return 8
		}
		if f.output.capacity-f.output.buf.Len() < 4096 {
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
	} else if f.input.source != nil {
		r |= stdinEvents(f.input.source) & (events | 24)
	}
	f.input.mu.Unlock()
	return r
}
func (t *task) checkWaitMask(ptr, size uint64) int64 {
	if ptr == 0 {
		return 0
	}
	if size != 8 {
		return -22
	}
	var mask [8]byte
	if !t.Read(ptr, mask[:]) {
		return -14
	}
	return 0
}

func (t *task) poll(num, a, b, c, d, e, sig uint64) int64 {
	timeout, mask, size := e, uint64(0), uint64(0)
	if num == 73 {
		timeout, mask, size = c, d, e
	} else if sig != 0 {
		var pack [16]byte
		if !t.Read(sig, pack[:]) {
			return -14
		}
		mask, size = le.Uint64(pack[:]), le.Uint64(pack[8:])
	}
	var delay time.Duration
	if timeout != 0 {
		var err int64
		if delay, err = t.readTimespec(timeout); err != 0 {
			return err
		}
	}
	if err := t.checkWaitMask(mask, size); err != 0 {
		return err
	}
	return t.pollReady(num == 73, a, b, c, d, timeout != 0, delay)
}

func (t *task) pollReady(poll bool, a, b, c, d uint64, timed bool, delay time.Duration) int64 {
	var count int64
	if poll {
		b = uint64(uint32(b))
		if b > t.limit(7)[0] {
			return -22
		}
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
		if int32(a) < 0 {
			return -22
		}
		a = uint64(uint32(a))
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
		if count > 0 || timed && t.timeout(delay) {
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
	if count == 0 && (!timed || !t.timeout(delay)) {
		return t.block()
	}
	t.Until = time.Time{}
	return count
}
func (t *task) mmap(addr, n, prot, flags, fd, off uint64) int64 {
	if flags&16 != 0 && t.sealed(addr, n) {
		return -1
	}
	result := t.mapMemory(addr, n, prot, flags, fd, off)
	if result < 0 {
		return result
	}
	start := uint64(result)
	if flags&16 != 0 {
		t.unmapSegments(start, n)
		t.ClearPolicy(start, n)
	}
	if prot == memory.Exec && t.isX86() {
		if err := t.protectRange(start, n, memory.Exec, -1); err != 0 {
			t.Unmap(start, n)
			return err
		}
	}
	if (t.LockFuture != 0 || flags&0x2000 != 0) && prot != 0 {
		if err := t.lockRange(start, n, true, t.LockFuture&4 != 0 && flags&0x2000 == 0); err != 0 {
			t.Unmap(start, n)
			return err
		}
	}
	return result
}

func (t *task) mapMemory(addr, n, prot, flags, fd, off uint64) int64 {
	if n == 0 || n >= memory.Limit || off&memory.Mask != 0 {
		return -22
	}
	if kind := flags & 15; kind != 1 && kind != 2 && !(kind == 3 && flags&32 == 0) {
		return -22
	}
	fixed := flags&(16|0x100000) != 0
	if fixed && addr&memory.Mask != 0 {
		return -22
	}
	if flags&0x100000 != 0 {
		if !t.Free(addr, n) {
			return -17
		}
	}
	if !fixed {
		addr = memory.Down(addr)
		if flags&0x40 != 0 && t.isX86() {
			// x86-64 MAP_32BIT uses a separate search window for small-model code.
			const low, high = 1 << 30, 1 << 31
			if addr == 0 || addr >= high || n > high-addr || !t.Free(addr, n) {
				addr = t.FindFree(low, high, n)
			}
		} else if addr == 0 || !t.Free(addr, n) {
			addr = t.Alloc(n)
		}
	}
	f := t.fds[int(fd)]
	if flags&32 == 0 && f != nil && f.bpf != nil {
		if f.bpf.Kind == bpfArray {
			return -22
		}
		return -524
	}
	if flags&32 == 0 && f != nil && f.secret != nil {
		if flags&1 == 0 || off+n < off || int64(off+n) < 0 {
			return -22
		}
		if addr == 0 || !t.MapSecret(f.secret, addr, n, off, uint8(prot)) {
			return -12
		}
		return int64(addr)
	}
	if flags&32 == 0 && f != nil && f.ring != nil {
		var err int64
		off, err = f.ring.mapOffset(off, n, flags)
		if err != 0 {
			return err
		}
	}
	if flags&32 == 0 && (f == nil || f.node == nil || f.flags&0x200000 != 0) {
		return -9
	}
	if flags&32 == 0 && f.flags&3 == 1 {
		return -13
	}
	if flags&32 == 0 && flags&1 != 0 && prot&2 != 0 {
		if f.flags&3 == 0 {
			return -13
		}
		if f.seals()&sealWrites != 0 {
			return -1
		}
	}
	if addr == 0 {
		return -12
	}
	// Shared anonymous mappings need a common backing object across fork,
	// even if neither process can access the pages before mprotect.
	if flags&(32|1) == 32 {
		var mapped bool
		switch {
		case flags&0x4000 != 0: // MAP_NORESERVE
			mapped = t.MapNoReserve(addr, n, uint8(prot))
		case prot == 0:
			mapped = t.Reserve(addr, n)
		default:
			mapped = t.MapAnonymous(addr, n, uint8(prot))
		}
		if !mapped {
			return -12
		}
		return int64(addr)
	}
	if flags&(32|1) == 0 {
		if data := f.node.Immutable(); off < uint64(len(data)) {
			if !t.MapImage(addr, n, uint8(prot), data[off:]) || !t.checkMappings(addr, n) {
				return -12
			}
			return int64(addr)
		}
	}
	if !t.Map(addr, n, uint8(prot), flags&1 != 0) {
		return -12
	}
	if flags&33 == 33 {
		t.BindAnonymous(addr, n)
	}
	if flags&32 == 0 && flags&1 != 0 && f.memfd != nil {
		if t.Memfd == nil {
			t.Memfd = make(map[uint64]memory.MemfdPage)
		}
		m := memory.MemfdPage{Inode: f.node.Stat().Ino, MayWrite: f.flags&3 != 0 && f.seals()&sealWrites == 0}
		for a := addr; a < addr+n; a += memory.PageSize {
			t.Memfd[a] = m
		}
	}
	if flags&32 == 0 {
		var shared []*[memory.PageSize]byte
		var mapping *vfs.FileMapping
		if flags&1 != 0 {
			shared = make([]*[memory.PageSize]byte, memory.Up(n)/memory.PageSize)
			count, err := f.node.MapShared(int64(off), shared, false, t.hasCapability(capSysResource))
			if err != nil && errno(err) != -19 {
				t.Unmap(addr, n)
				return errno(err)
			}
			if count > 0 {
				mapping = t.fs().HoldMapping(f.node.Stat().Ino, int64(off), count)
			}
		}
		for i := uint64(0); i < n; i += memory.PageSize {
			p := t.PageAt(addr + i)
			if p.Shared && shared[i/memory.PageSize] != nil {
				p.Data = shared[i/memory.PageSize]
				if mapping != nil {
					t.BindFile(addr+i, mapping, int64(off+i))
				}
				continue
			}
			if !t.admitPages(1, nil, 0) {
				t.Unmap(addr, n)
				return -12
			}
			p.Data = new([4096]byte)
			_, err := f.node.ReadAt(p.Data[:], int64(off+i))
			if err != nil && err != io.EOF {
				t.Unmap(addr, n)
				return errno(err)
			}
		}
		if len(shared) > 0 && !t.checkMappings(addr, n) {
			return -12
		}
	}
	return int64(addr)
}
func (t *task) remap(a, b, c, d, e uint64) int64 {
	const mayMove, fixed, dontUnmap = 1, 2, 4
	if d&^(mayMove|fixed|dontUnmap) != 0 || a&memory.Mask != 0 || c == 0 || !memory.Valid(a, b) || c >= memory.Limit {
		return -22
	}
	b = memory.Up(b)
	c = memory.Up(c)
	if d&(fixed|dontUnmap) != 0 {
		if d&mayMove == 0 || d&dontUnmap != 0 && b != c || e&memory.Mask != 0 || !memory.Valid(e, c) || e < a+b && a < e+c {
			return -22
		}
	}
	if t.sealed(a, max(b, 1)) || d&fixed != 0 && t.sealed(e, c) {
		return -1
	}
	prot, shared, ok := t.Mapping(a)
	if !ok {
		return -14
	}
	if b == 0 && !shared {
		return -22
	}
	noReserve := t.NoReserve(a)
	page := t.PageAt(a)
	anonymous := page == nil || page.Anonymous()
	mapAnonymous := func(addr, n uint64) bool {
		if noReserve {
			return t.MapNoReserve(addr, n, prot)
		}
		if prot == 0 {
			return t.Reserve(addr, n)
		}
		return t.MapAnonymous(addr, n, prot)
	}
	key := t.ProtectionKeys[a]
	inheritKey := func(addr, n uint64) {
		if key != 0 {
			for off := uint64(0); off < n; off += memory.PageSize {
				t.ProtectionKeys[addr+off] = key
			}
		}
	}
	mapRange := func(addr, n, offset uint64) bool {
		var mapped bool
		if f, off := t.SecretAt(a); f != nil {
			mapped = t.MapSecret(f, addr, n, off+offset, prot)
		} else if anonymous {
			mapped = mapAnonymous(addr, n)
		} else {
			mapped = t.Map(addr, n, prot, shared)
		}
		if mapped {
			if d&fixed != 0 {
				t.ClearPolicy(addr, n)
			}
			inheritKey(addr, n)
		}
		return mapped
	}
	if d&fixed == 0 && d&dontUnmap != 0 {
		if e == 0 || !t.Free(e, c) {
			e = t.Alloc(c)
		}
	} else if d&fixed == 0 {
		if c <= b {
			t.Unmap(a+c, b-c)
			return int64(a)
		}
		if t.Free(a+b, c-b) && mapRange(a+b, c-b, b) {
			return int64(a)
		}
		if d&mayMove == 0 {
			return -12
		}
		e = t.Alloc(c)
	}
	alias := shared && (b == 0 || d&dontUnmap != 0)
	if alias {
		for off := uint64(0); off < c; off += memory.PageSize {
			if p := t.PageAt(a + off); p == nil || !p.Shared {
				return -14
			}
		}
	}
	// A move transfers existing pages and reservations without charging
	// them twice. Only growth and mappings that retain the source need
	// fresh backing.
	if e == 0 {
		return -12
	}
	if alias || d&dontUnmap != 0 {
		if !mapRange(e, c, 0) {
			return -12
		}
	} else if c > b {
		if !anonymous || !noReserve && prot != 0 {
			if !t.CanReplace(e, c, c-b) {
				return -12
			}
			t.Unmap(e, b)
		}
		if !mapRange(e+b, c-b, b) {
			return -12
		}
	}
	if alias {
		if f, _ := t.SecretAt(a); f == nil {
			for off := uint64(0); off < c; off += memory.PageSize {
				src, dst := t.PageAt(a+off), t.PageAt(e+off)
				if src.Data == nil {
					if !t.admitPages(1, nil, 0) {
						t.Unmap(e, c)
						return -12
					}
					src.Data = new([memory.PageSize]byte)
				}
				dst.Data, dst.Prot = src.Data, src.Prot
				t.AliasFile(a+off, e+off)
				if ref, ok := t.SharedAnon[a+off]; ok {
					t.SharedAnon[e+off] = ref
				}
				if key, ok := t.ProtectionKeys[a+off]; ok {
					t.ProtectionKeys[e+off] = key
				}
				if m, ok := t.Memfd[a+off]; ok {
					t.Memfd[e+off] = m
				}
			}
		}
		return int64(e)
	}
	t.Move(a, min(b, c), e)
	if d&dontUnmap != 0 {
		// The original private address range faults back in as zero pages.
		if !mapAnonymous(a, b) {
			return -12
		}
		inheritKey(a, b)
	} else {
		t.Unmap(a, b)
	}
	return int64(e)
}
func (t *task) syscall(num uint64, args [6]uint64) int64 {
	if t.Space != nil && t.HasSecrets() {
		defer t.BeginUserCopy(t.limit(8)[0])()
	}
	a, b, c, d, e, g := args[0], args[1], args[2], args[3], args[4], args[5]
	fd := int(a)
	f := t.fds[fd]
	switch num {
	case 0, 1, 2, 3, 4, 292:
		return t.aioCall(num, a, b, c, d, e, g)
	case 425:
		return t.setupRing(a, b)
	case 426, 427:
		if num == 427 {
			op := uint32(b) &^ (1 << 31)
			if op >= ringRegisterLast {
				return -22
			}
			if int32(a) == -1 {
				return t.registerWithoutRing(op, c, uint32(d))
			}
		}
		if f == nil {
			return -9
		}
		if f.ring == nil {
			return -95
		}
		if num == 426 {
			return t.enterRing(f, b, c, d, e, g)
		}
		return t.registerRing(f, b, c, d)
	case 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 463, 464, 465, 466:
		return t.xattr(num, args)
	case 17:
		dir := t.getcwd()
		if b <= uint64(len(dir)) {
			return -34
		}
		if !t.Write(a, []byte(dir+"\x00")) {
			return -14
		}
		return int64(len(dir) + 1)
	case 19:
		if b & ^uint64(1|nonblock|cloexec) != 0 {
			return -22
		}
		return t.addfd(&file{name: "anon_inode:[eventfd]", flags: int(b)&nonblock | 2, event: &event{Value: uint64(uint32(a)), Semaphore: b&1 != 0}}, 0, b&cloexec != 0)
	case 20:
		if a & ^uint64(cloexec) != 0 {
			return -22
		}
		return t.addfd(&file{watches: map[watchKey]*watch{}, name: "anon_inode:[eventpoll]", flags: 2}, 0, a&cloexec != 0)
	case 21, 22, 441:
		if num != 21 {
			if err := t.checkWaitMask(e, g); err != 0 {
				return err
			}
		}
		return t.epoll(num, f, b, c, d, e)
	case 23, 24, 25:
		if num == 24 && (uint32(c)&^cloexec != 0 || uint32(a) == uint32(b)) {
			return -22
		}
		if f == nil {
			return -9
		}
		if num == 23 {
			return t.addfd(f, 0, false)
		}
		if num == 24 {
			b = uint64(uint32(b))
			if b >= t.limit(7)[0] {
				return -9
			}
			t.closefd(int(b))
			return t.addfd(f, int(b), c&cloexec != 0)
		}
		switch b {
		case 1031, 1032:
			return f.pipeCapacity(b == 1031, uint32(c))
		case 1033:
			return t.addSeals(f, uint64(uint32(c)))
		case 1034:
			if f.memfd == nil {
				return -22
			}
			return int64(f.seals())
		case 0, 1030:
			if c >= t.limit(7)[0] {
				return -22
			}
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
			flags := f.flags &^ cloexec
			if f.sock != nil && f.sock.async {
				flags |= asyncIO
			}
			return int64(flags)
		case 4:
			if f.flags&0x200000 != 0 {
				return -9
			}
			if f.node != nil && (f.flags^int(c))&0x400 != 0 {
				if err := f.node.SetAppend(c&0x400 != 0); err != nil {
					return errno(err)
				}
			}
			if f.sock != nil {
				t.setSocketAsync(f.sock, c&asyncIO != 0)
			}
			const mutable = 0x400 | nonblock | 0x10000 | 0x40000 // APPEND, NONBLOCK, DIRECT, NOATIME
			f.flags = f.flags&^mutable | int(c)&mutable
			return 0
		case 5, 6, 7, 36, 37, 38:
			return t.recordLock(f, b, c)
		case 8, 9: // F_SETOWN, F_GETOWN
			if f.sock == nil {
				return -22
			}
			if b == 8 {
				return t.setSocketOwner(f.sock, int(int32(c)))
			}
			return int64(f.sock.owner)
		}
		return -22
	case 262:
		return t.fanInit(a, b)
	case 263:
		return t.fanMark(f, b, c, d, e)
	case 26, 27, 28:
		return t.inotifyCall(num, a, b, c)
	case 29:
		return t.ioctl(f, b, c)
	case 30, 31:
		return t.ioprio(num == 30, a, b, c)
	case 32:
		return t.flock(f, b)
	case 33, 34, 35:
		name, code := t.resolvePath(a, b, false)
		if code != 0 {
			return code
		}
		if len(t.Landlock) != 0 {
			right := landlockMake(uint32(c), uint32(d) == 0)
			if num == 34 {
				right = llMakeDir
			} else if num == 35 {
				right = landlockRemove(c&512 != 0)
			}
			if err := t.landlockParent(name, right); err != 0 {
				return err
			}
		}
		if num == 33 {
			return t.mknodat(name, uint32(c), uint32(d))
		}
		if num == 34 {
			return t.pathResult(name, inCreate|inDir, t.creator().Mkdir(name, uint32(c)&^t.Umask))
		}
		mask := uint32(inDelete)
		if c&512 != 0 {
			mask |= inDir
		}
		var node *vfs.Node
		if len(t.notifiers) > 0 {
			node, _ = t.fs().Lookup(name, false)
		}
		err := t.fs().Remove(name, c&512 != 0)
		if err == nil && node != nil {
			t.inodeEvent(node, node.Path(), mask, 0)
		}
		return errno(err)
	case 36:
		s, ok := t.String(a)
		if !ok {
			return -14
		}
		name, code := t.resolvePath(b, c, false)
		if code != 0 {
			return code
		}
		if err := t.landlockParent(name, llMakeSym); err != 0 {
			return err
		}
		return t.pathResult(name, inCreate, t.creator().Symlink(s, name))
	case 37:
		return t.linkAt(args)
	case 38, 276:
		old, code := t.resolvePath(a, b, false)
		if code != 0 {
			return code
		}
		name, code := t.resolvePath(c, d, false)
		if code != 0 {
			return code
		}
		if len(t.Landlock) != 0 {
			src, err := t.fs().Lookup(old, false)
			if err != nil {
				return errno(err)
			}
			old = src.Path()
			if err := t.landlockRefer(src, name, num, args); err != 0 {
				return err
			}
		}
		if num == 38 {
			e = 0
		}
		return t.rename(old, name, e)
	case 39, 40, 41, 60, 428, 429, 430, 431, 432, 433, 442, 443, 457, 458, 467:
		if !t.landlockMount(num, b) {
			return -1
		}
		return t.mountCall(num, args)
	case 43, 44:
		var name string
		var node *vfs.Node
		if num == 43 {
			var code int64
			name, code = t.resolvePath(atCWD, a, true)
			if code != 0 {
				return code
			}
			var err error
			node, err = t.fs().Lookup(name, true)
			if err != nil && t.virtual(name) == nil {
				return errno(err)
			}
		} else {
			if f == nil {
				return -9
			}
			name, node = f.name, f.node
		}
		m := mountFor(t.mountTable(), name)
		v := make([]byte, 120)
		var total, free uint64
		if node != nil && node.IsHost() {
			limit, used, err := node.HostUsage()
			if err != nil {
				return errno(err)
			}
			// An unlimited host directory is independent of the root budget.
			total, free = 1<<24, 1<<24
			if limit > 0 {
				total = (uint64(limit) + 4095) / 4096
				free = uint64(max(0, limit-used)) / 4096
			}
		} else {
			total, free = t.mountBlocks(m)
		}
		for i, x := range []uint64{mountMagic(m), 4096, total, free, free, 1 << 20, freeInodes, 1, 255, 4096, m.Flags & 15} {
			le.PutUint64(v[i*8:], x)
		}
		return t.copyout(b, v)
	case 47:
		return f.allocate(b, c, d, t.hasCapability(capSysResource))
	case 48, 439:
		if num == 48 {
			d = 0
		}
		return t.accessAt(a, b, uint32(c), uint32(d))
	case 53, 452:
		if num == 53 {
			d = 0
		}
		if uint32(d)&^(atNoFollow|atEmptyPath) != 0 {
			return -22
		}
		if b == 0 {
			return -14
		}
		n, code := t.attributeNode(a, b, uint64(uint32(d)), true)
		if code != 0 {
			return code
		}
		if n.Stat().Mode&vfs.TypeMask == vfs.Symlink {
			return -95
		}
		return t.pathResult(n.Path(), inAttrib, n.Chmod(uint32(c)))
	case 54:
		if uint32(e)&^(atNoFollow|atEmptyPath) != 0 {
			return -22
		}
		n, code := t.attributeNode(a, b, uint64(uint32(e)), true)
		if code != 0 {
			return code
		}
		return t.pathResult(n.Path(), inAttrib, n.ChownAs(int(int32(c)), int(int32(d)), t.hasCapability(capSysResource)))
	case 88:
		return t.utimensat(a, b, c, uint32(d))
	case 45, 46, 49, 52, 55:
		if num == 46 && f != nil && f.secret != nil {
			if int64(b) < 0 || f.secret.Size != 0 {
				return -22
			}
			if b > t.limit(1)[0] {
				t.signal(25)
				return -27
			}
			f.secret.Size = b
			return 0
		}
		var n *vfs.Node
		var err error
		switch num {
		case 46, 52, 55:
			if f == nil || f.node == nil {
				return -9
			}
			n = f.node
		case 45, 49:
			name, code := t.resolvePath(atCWD, a, true)
			if code != 0 {
				return code
			}
			n, err = t.fs().Lookup(name, true)
		}
		if err != nil {
			return errno(err)
		}
		if n == nil {
			return -9
		}
		switch num {
		case 45, 46:
			if int64(b) < 0 {
				return -22
			}
			if num == 46 && f.denied&llTruncate != 0 || num == 45 && len(t.Landlock) != 0 && t.landlockPath(n.Path()).mask()&llTruncate != 0 {
				return -13
			}
			if b > t.limit(1)[0] && int64(b) > n.Stat().Size {
				t.signal(25)
				return -27
			}
			if num == 46 {
				res := f.resize(int64(b))
				if res == 0 {
					t.pathEvent(n.Path(), inModify, 0)
				}
				return res
			}
			return t.pathResult(n.Path(), inModify, n.Truncate(int64(b)))
		case 49:
			if !n.IsDir() {
				return -20
			}
			t.setDirectory(n.Path())
			return 0
		case 52:
			if f.seals()&sealExec != 0 && (n.Stat().Mode^uint32(b))&0111 != 0 {
				return -1
			}
			return t.pathResult(n.Path(), inAttrib, n.Chmod(uint32(b)))
		case 55:
			return t.pathResult(n.Path(), inAttrib, n.ChownAs(int(int32(b)), int(int32(c)), t.hasCapability(capSysResource)))
		}
	case 50:
		name, code := t.directoryFD(int32(a))
		if code != 0 {
			return code
		}
		t.setDirectory(name)
		return 0
	case 51:
		return t.changeRoot(a)
	case 472:
		return t.fchroot(int32(a), uint32(b))
	case 56:
		return t.openAt(a, b, c, d, 0)
	case 264:
		return t.nameHandle(a, b, c, d, e)
	case 265:
		return t.openHandle(f, b, c)
	case 451:
		return t.cacheStat(f, b, c, d)
	case 468, 469:
		return t.fileAttrs(num == 469, a, b, c, d, e)
	case 437:
		return t.openat2(a, b, c, d)
	case 57:
		return t.closefd(fd)
	case 58:
		return t.vhangup()
	case 59:
		if uint32(b)&^(cloexec|nonblock|0x10000|0x80) != 0 {
			return -22
		}
		s := newStream()
		s.pipe = true
		r := t.addfd(&file{input: s, flags: int(b) & nonblock}, 0, b&cloexec != 0)
		if r < 0 {
			return r
		}
		w := t.addfd(&file{output: s, flags: 1 | int(b)&(nonblock|0x10000)}, 0, b&cloexec != 0)
		if w < 0 {
			t.closefd(int(r))
			return w
		}
		if !t.Put64(a, uint64(r)|uint64(w)<<32) {
			t.closefd(int(r))
			t.closefd(int(w))
			return -14
		}
		return 0
	case 61:
		return t.dirents(f, b, c, false)
	case 62:
		if f == nil {
			return -9
		}
		if f.notify != nil && f.notify.Fan != nil {
			return f.offset // fanotify uses noop_llseek.
		}
		if f.listener != 0 || f.uffd != nil || f.secret != nil || f.bpf != nil {
			return -29
		}
		if f.input != nil || f.output != nil || f.ruleset != nil {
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
			if f == nil {
				return -9
			}
			if _, err := t.vectors(b, c); err != 0 {
				return err
			}
			return -95
		}
		op := 69 + num - 286
		if int64(d) == -1 {
			op -= 4
		}
		return t.transfer(op, f, b, c, d)
	case 71:
		return t.splice(num, t.fds[int(b)], f, c, 0, d, 0)
	case 75:
		return t.vmsplice(f, b, c, d)
	case 76, 285:
		return t.splice(num, f, t.fds[int(c)], b, d, e, g)
	case 77:
		return t.splice(num, f, t.fds[int(b)], 0, 0, c, d)
	case 84:
		if f == nil {
			return -9
		}
		if f.node == nil {
			return -29
		}
		if int64(b) < 0 || int64(c) < 0 || int64(b+c) < 0 || d&^7 != 0 {
			return -22
		}
		return errno(f.node.Sync())
	case 72, 73:
		return t.poll(num, a, b, c, d, e, g)
	case 74:
		return t.signalfd(a, b, c, d)
	case 78:
		if int32(d) <= 0 {
			return -22
		}
		name, code := t.resolvePath(a, b, false)
		if code != 0 {
			return code
		}
		var target string
		var err error
		if entry, ok := t.lookupProc(name); ok {
			if entry.link == "" && entry.fd == nil {
				return -22
			}
			target = entry.link
		} else {
			target, err = t.fs().Readlink(name)
		}
		if err != nil {
			return errno(err)
		}
		n := min(uint64(len(target)), uint64(uint32(d)))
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
			if d&0x80000000 != 0 || c&0x6000 == 0x6000 || uint32(c)&^uint32(0x7900) != 0 {
				return -22
			}
			ptr = e
			flags = c
		}
		writeStat := func(name string, node *vfs.Node, info vfs.Info) int64 {
			if num != 291 {
				return t.stat(ptr, info)
			}
			return t.statx(ptr, info, d, t.statxMountID(name, node))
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
				return writeStat(f.name, f.node, entry.info(f.flags&0x8000 == 0))
			}
			return writeStat(f.name, f.node, f.info())
		}
		if raw == "" && flags&4096 != 0 && int32(a) == -100 {
			raw = "."
		}
		name, code := t.resolveName(a, raw, flags&256 == 0, 0)
		if code != 0 {
			return code
		}
		if entry, ok := t.lookupProc(name); ok {
			if flags&256 != 0 || entry.mode&vfs.TypeMask != vfs.Symlink {
				return writeStat(name, nil, entry.info(flags&256 == 0))
			}
			if entry.ns.ID != 0 {
				return writeStat(name, nil, (&file{ns: entry.ns}).info())
			}
			if entry.fd != nil {
				return writeStat(entry.fd.name, entry.fd.node, entry.fd.info())
			}
			name = entry.link
		}
		if data := t.virtual(name); data != nil {
			return writeStat(name, nil, (&file{data: data}).info())
		}
		n, err := t.fs().Lookup(name, flags&256 == 0)
		if err != nil {
			return errno(err)
		}
		return writeStat(name, n, n.Stat())
	case 81:
		// Linux sync(2) waits for writeback and has no error return.
		_ = t.fs().Sync()
		return 0
	case 267:
		if f == nil || f.flags&0x200000 != 0 {
			return -9
		}
		return errno(t.fs().Sync())
	case 82, 83:
		if f != nil && f.disk != nil {
			return errno(t.syncDisk(f))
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
	case 89:
		return t.acct(a)
	case 90, 91:
		return t.capabilities(num, a, b)
	case 92:
		// arm64_personality rejects PER_LINUX32 without AArch32 EL0.
		if uint8(a) == perLinux32 && !t.isX86() {
			return -22
		}
		old := t.Personality
		if uint32(a) != 0xffffffff {
			t.Personality = uint32(a)
		}
		return int64(old)
	case 93, 94:
		if num == 94 {
			for _, other := range t.tasks {
				if other.Group == t.Group && other != t {
					other.exit(int(a&255), 0, nil)
				}
			}
		}
		if !t.traceExit(int(a&255), 0) {
			t.exit(int(a&255), 0, nil)
		}
		return 0
	case 95:
		return t.waitID(int32(a), int32(b), c, uint32(d), e)
	case 96:
		t.ClearTID = a
		return int64(t.ID)
	case 98, 449, 454, 455, 456:
		return t.futex(num, args)
	case 99, 100:
		return t.robustList(num, a, b, c)
	case 128:
		return t.restartSyscall(args)
	case 133:
		if b != 8 {
			return -22
		}
		var mask [8]byte
		if !t.Read(a, mask[:]) {
			return -14
		}
		return t.blockOnEvent()
	case 132:
		return t.sigaltstack(a, b)
	case 136:
		if b > 8 {
			return -22
		}
		var pending [8]byte
		le.PutUint64(pending[:], t.Pending&t.Mask)
		return t.copyout(a, pending[:b])
	case 139:
		return t.sigreturn()
	case 227:
		return t.syncMemory(a, b, uint32(c))
	case 124:
		return 0
	case 101:
		return t.nanosleep(1, 0, a)
	case 102, 103:
		if uint32(a) > 2 {
			return -22
		}
		timer := &t.processTimers().Interval[uint32(a)]
		if num == 102 {
			return t.getTimer(timer, b, time.Microsecond)
		}
		return t.setitimer(timer, uint32(a), b, c)
	case 104:
		return t.kexecLoad(b, c, d)
	case 142:
		return t.reboot(uint32(a), uint32(b), uint32(c), d)
	case 294:
		return t.kexecFileLoad(int32(a), e)
	case 105, 106, 273: // init_module, delete_module, finit_module
		return t.module(num, a, b, c)
	case 107, 108, 109, 110, 111:
		return t.posixTimer(num, int32(a), b, c, d)
	case 113, 114, 169:
		return t.clockTime(num, a, b)
	case 171:
		return t.adjtimex(a)
	case 266:
		if int32(a) == 0 {
			return t.adjtimex(b)
		}
		if rc := t.clockTime(114, a, 0); rc != 0 {
			return rc
		}
		return -95
	case 115:
		return t.nanosleep(int32(a), b, c)
	case 117:
		return t.ptrace(a, b, c, d)
	case 116:
		return t.syslog(int32(a), b, int32(c))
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
	case 129, 130, 131, 138, 240:
		return t.sendSignal(num, a, b, c, d)
	case 134:
		return t.sigaction(a, b, c, d)
	case 135:
		return t.sigprocmask(a, b, c, d)
	case 137:
		return t.sigtimedwait(a, b, c, d)
	case 140, 141:
		return t.priority(num == 140, uint32(a), uint32(b), int32(c))
	case 143, 144, 145, 146, 147, 149, 151, 152:
		return t.setIDs(num, uint32(a), uint32(b), uint32(c))
	case 148, 150:
		ids := t.ids(num == 150)
		if !t.Put32(a, ids.Real) || !t.Put32(b, ids.Effective) || !t.Put32(c, ids.Saved) {
			return -14
		}
		return 0
	case 153:
		return t.times(a)
	case 154, 155, 156, 157:
		return t.processGroup(num, int(int32(a)), int(int32(b)))
	case 158, 159:
		return t.groups(num == 159, a, b)
	case 161, 162:
		if !t.hasCapability(capSysAdmin) {
			return -1
		}
		b = uint64(uint32(b))
		if b > UTSNameLen {
			return -22
		}
		buf := make([]byte, b)
		if !t.Read(a, buf) {
			return -14
		}
		t.setName(num == 161, string(buf))
		return 0
	case 160:
		const width = UTSNameLen + 1
		fields := [...]string{"Linux", t.hostName(), kernelRelease, kernelBuild, t.machineName(), "(none)"}
		if domain := t.utsName().Domain; domain != "" {
			fields[5] = domain
		}
		data := make([]byte, len(fields)*width)
		for i, s := range fields {
			copy(data[i*width:i*width+UTSNameLen], s)
		}
		return t.copyout(a, data)
	case 163:
		if b == 0 {
			return -14
		}
		return t.prlimit(0, a, 0, b)
	case 164:
		if b == 0 {
			return -14
		}
		return t.prlimit(0, a, b, 0)
	case 261:
		return t.prlimit(a, b, c, d)
	case 168:
		if a != 0 && !t.Put32(a, uint32(t.processor())) || b != 0 && !t.Put32(b, 0) {
			return -14
		}
		return 0
	case 112:
		if int32(a) != 0 {
			return -22
		}
		return t.setWallTime(b, 0, time.Nanosecond)
	case 170:
		return t.setWallTime(a, b, time.Microsecond)
	case 165:
		return t.getrusage(int32(a), b)
	case 166:
		old := t.Umask
		t.Umask = uint32(a) & 0777
		t.syncFSState()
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
		case 21: // PR_GET_SECCOMP
			return int64(t.SeccompMode)
		case 22: // PR_SET_SECCOMP
			if b == 1 {
				return t.seccomp(0, 0, 0)
			}
			if b == 2 {
				return t.seccomp(1, 0, c)
			}
			return -22
		case 23: // PR_CAPBSET_READ
			if b > 40 {
				return -22
			}
			return int64(t.Cmd.Capabilities >> b & 1)
		case 0x41555856: // PR_GET_AUXV returns the entire saved capacity, even on short copies.
			if d|e != 0 {
				return -22
			}
			var saved [28 * 16]byte
			size := uint64(27 * 16) // AT_VECTOR_SIZE_BASE + architecture entries + AT_NULL
			if t.isX86() {
				size = uint64(len(saved))
			}
			copy(saved[:], t.Auxv)
			if c != 0 && !t.Write(b, saved[:min(c, size)]) {
				return -14
			}
			return int64(size)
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
		return int64(t.ppid())
	case 174:
		return int64(t.ids(false).Real)
	case 175:
		return int64(t.UID)
	case 176:
		return int64(t.ids(true).Real)
	case 177:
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
	case 180, 181, 182, 183, 184, 185:
		return t.mqueue(num, args)
	case 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197:
		return t.sysvIPC(num, args)
	case 213, 223:
		if f == nil || f.flags&0x200000 != 0 || num == 213 && f.flags&3 == 1 {
			return -9
		}
		if f.input != nil || f.output != nil || f.sock != nil {
			if num == 213 {
				return -22
			}
			return -29
		}
		if num == 223 && (int64(c) < 0 || uint32(d) > 5) {
			return -22
		}
		return 0
	case 214:
		if a >= t.Heap && a < memory.Limit {
			lo, hi := memory.Up(t.Brk), memory.Up(a)
			if hi > lo {
				if !t.Free(lo, hi-lo) || !t.MapAnonymous(lo, hi-lo, 3) {
					return int64(t.Brk)
				}
				if t.LockFuture != 0 && t.lockRange(lo, hi-lo, true, t.LockFuture&4 != 0) != 0 {
					t.Unmap(lo, hi-lo)
					return int64(t.Brk)
				}
			} else {
				if t.sealed(hi, lo-hi) {
					return int64(t.Brk)
				}
				t.Unmap(hi, lo-hi)
			}
			t.Brk = a
		}
		return int64(t.Brk)
	case 215:
		if a&4095 != 0 || b == 0 || !memory.Valid(a, b) {
			return -22
		}
		if t.sealed(a, b) {
			return -1
		}
		t.Unmap(a, b)
		t.unmapSegments(a, b)
		return 0
	case 216:
		return t.remap(a, b, c, d, e)
	case 217, 218:
		return t.addOrRequestKey(num, a, b, c, d, e)
	case 219:
		return t.keyctl(a, b, c, d, e)
	case 220:
		return t.cloneProcess(a, b, c, d, e, c)
	case 435:
		return t.clone3(a, b)
	case 424, 434, 438:
		return t.pidOperation(num, a, b, c, d)
	case 270, 271:
		return t.processVM(num == 271, args)
	case 274, 275:
		return t.schedAttr(num == 274, a, b, c, d)
	case 127:
		a = uint64(uint32(a))
		if int32(a) < 0 {
			return -22
		}
		if a != 0 && t.tasks[int(a)] == nil {
			return -3
		}
		return t.words(b, 0, 100000000)
	case 221, 281:
		at := uint64(0xffffff9c)
		if num == 281 {
			if uint32(e)&^(atEmptyPath|atNoFollow) != 0 {
				return -22
			}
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
		flags := uint64(0)
		if num == 281 {
			flags = e
		}
		if a == 0 {
			return -14
		}
		name, file, code := t.atTarget(at, a, flags)
		if code != 0 {
			return code
		}
		var node *vfs.Node
		if file != nil {
			node = file.node
			if node == nil {
				return -13
			}
			name = node.Path()
		} else if entry, ok := t.lookupProc(name); ok && (entry.leaf == "exe" || entry.fd != nil) {
			if flags&atNoFollow != 0 {
				return -40
			}
			if !t.landlockTrace(entry.task) {
				return -13
			}
			name = entry.link
			if entry.fd != nil {
				node = entry.fd.node
				if node == nil {
					return -13
				}
			}
		}
		if flags&atNoFollow != 0 {
			n := node
			if n == nil {
				var err error
				n, err = t.fs().Lookup(name, false)
				if err != nil {
					return errno(err)
				}
			}
			if n.Stat().Mode&vfs.TypeMask == vfs.Symlink {
				return -40
			}
		}
		if err := t.execFile(name, argv, env, node); err != nil {
			return errno(err)
		}
		return resume
	case 222:
		return t.mmap(a, b, c, d, e, g)
	case 224:
		return t.swap(a, uint32(b), true)
	case 225:
		return t.swap(a, 0, false)
	case 226, 288:
		if a&memory.Mask != 0 || c&0x3000000 == 0x3000000 {
			return -22
		}
		if b == 0 {
			return 0
		}
		if c&^uint64(7) != 0 {
			return -22
		}
		key := int32(-1)
		if num == 288 {
			key = int32(d)
			if key != -1 && !t.keyAllocated(key) {
				return -22
			}
		}
		return t.protectRange(a, b, uint8(c), key)
	case 289:
		return t.allocateKey(a, b)
	case 290:
		if !t.keyAllocated(int32(a)) {
			return -22
		}
		t.Keys &^= 1 << uint32(a)
		return 0
	case 293:
		return t.rseq(a, uint32(b), uint32(c), uint32(d))
	case 471:
		return -38 // CONFIG_RSEQ_SLICE_EXTENSION is disabled.
	case 462:
		return t.mseal(a, b, c)
	case 444:
		return t.landlockCreate(a, b, uint32(c))
	case 445:
		return t.landlockAdd(int32(a), uint32(b), c, uint32(d))
	case 446:
		return t.landlockRestrict(int32(a), uint32(b))
	case 459:
		return t.lsmGet(uint32(a), b, c, uint32(d))
	case 460:
		return t.lsmSet(uint32(a), b, uint32(c), uint32(d))
	case 461:
		return t.lsmList(a, b, uint32(c))
	case 234:
		return t.remapFilePages(a, b, c, d, e)
	case 228, 229, 230, 231, 284:
		return t.memoryLock(num, a, b, c)
	case 235, 236, 237, 238, 239, 450:
		return t.numa(num, a, b, c, d, e, g)
	case 440:
		return t.processMadvise(a, b, c, d, e)
	case 448:
		return t.processMrelease(a, b)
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
		return t.advise(a, b, c)
	case 241:
		return t.perfOpen(a, int(int32(b)), int(int32(c)), int(int32(d)), e)
	case 260:
		return t.wait(int32(a), b, uint32(c), d)
	case 277:
		return t.seccomp(a, b, c)
	case 280:
		return t.bpf(a, b, c, d, e)
	case 282:
		return t.userfaultfd(a)
	case 447:
		return t.secretfd(a)
	case 453:
		// Neither guest CPU exposes user shadow stacks (CET or GCS).
		return -95
	case 283:
		return t.memoryBarrier(uint32(a), uint32(b), int32(c))
	case 279:
		b = uint64(uint32(b))
		if b&^31 != 0 || b&24 == 24 {
			return -22
		}
		name := "/dev/shm/.memfd-" + rand.Text()
		mode := uint32(0777)
		if b&8 != 0 {
			mode = 0666
		}
		fd := t.openFile(name, 0xc2, mode, true)
		if fd < 0 {
			return fd
		}
		t.fs().Remove(name, false)
		m := t.fds[int(fd)]
		m.memfd = new(uint64)
		m.flags = 2
		if b&8 != 0 {
			*m.memfd = sealExec
		} else if b&2 == 0 {
			*m.memfd = sealSeal
		}
		t.clo[int(fd)] = b&1 != 0
		return fd
	case 278:
		if uint32(c)&^uint32(7) != 0 || c&6 == 6 {
			return -22
		}
		data := make([]byte, min(b, 1<<20))
		rand.Read(data)
		for done := 0; done < len(data); {
			n := min(len(data)-done, memory.PageSize-int(a&memory.Mask))
			if !t.Write(a, data[done:done+n]) {
				if done == 0 {
					return -14
				}
				return int64(done)
			}
			done += n
			a += uint64(n)
		}
		return int64(len(data))
	case 97:
		return t.unshare(a)
	case 268:
		return t.setns(f, b)
	case 470:
		return t.listns(a, b, c, d)
	case 272:
		return t.kcmp(a, b, c, d, e)
	case 436:
		if a > b || c&^6 != 0 {
			return -22
		}
		if c&2 != 0 {
			t.unshare(0x400)
		}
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
