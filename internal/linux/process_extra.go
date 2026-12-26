package linux

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func (t *task) setWallTime(ptr, timezone uint64, unit time.Duration) int64 {
	var v time.Duration
	if ptr != 0 || unit == time.Nanosecond {
		var data [16]byte
		if !t.Read(ptr, data[:]) {
			return -14
		}
		var valid bool
		v, valid = timerDuration(data[:], unit)
		if !valid {
			return -22
		}
	}
	var tz [8]byte
	if timezone != 0 && !t.Read(timezone, tz[:]) {
		return -14
	}
	if !t.hasCapability(capSysTime) {
		return -1
	}
	if timezone != 0 {
		west := int32(le.Uint32(tz[:]))
		if west < -900 || west > 900 {
			return -22
		}
		t.adjust.Timezone = le.Uint64(tz[:])
	}
	if ptr != 0 {
		if v < time.Since(t.started) {
			return -22
		}
		t.wallOffset = int64(v) - time.Now().UnixNano()
		t.adjust.Start = time.Since(t.started)
		t.adjust.Offset = 0
		t.syncQuotaClock()
	}
	return 0
}

func (t *task) limit(resource uint64) [2]uint64 {
	if v, ok := t.Limits[resource]; ok {
		return v
	}
	v := ^uint64(0)
	switch resource {
	case 3:
		v = 8 << 20
	case 6, 7:
		v = 65536
	case 13, 14: // RLIMIT_NICE and RLIMIT_RTPRIO
		v = 0
	}
	return [2]uint64{v, v}
}

func (t *task) prlimit(pid, resource, set, get uint64) int64 {
	pid, resource = uint64(uint32(pid)), uint64(uint32(resource))
	var data [16]byte
	if set != 0 && !t.Read(set, data[:]) {
		return -14
	}
	p := t
	if pid != 0 {
		p = t.tasks[int(pid)]
		if p == nil {
			return -3
		}
	}
	if resource >= 16 {
		return -22
	}
	old := p.limit(resource)
	if set != 0 {
		cur, maxVal := le.Uint64(data[:]), le.Uint64(data[8:])
		if cur > maxVal {
			return -22
		}
		if maxVal > old[1] && !t.hasCapability(capSysResource) {
			return -1
		}
		if p.Limits == nil {
			p.Limits = make(map[uint64][2]uint64)
			for _, q := range p.tasks {
				if p.Group == q.Group {
					q.Limits = p.Limits
				}
			}
		}
		p.Limits[resource] = [2]uint64{cur, maxVal}
	}
	if get != 0 {
		return t.words(get, old[:]...)
	}
	return 0
}

func (t *task) pidOperation(num, fd, b, c, d uint64) int64 {
	if num == 434 {
		b = uint64(uint32(b))
		if int32(fd) <= 0 || b&^(nonblock|0x80) != 0 {
			return -22
		}
		target := t.tasks[int(int32(fd))]
		if target == nil {
			return -3
		}
		if target.tgid() != target.ID && b&0x80 == 0 {
			return -2
		}
		return t.addfd(&file{name: "anon_inode:[pidfd]", pidfd: target.ID, flags: int(b) | 2}, 0, true)
	}
	const (
		thread       = 1
		threadGroup  = 2
		processGroup = 4
	)
	scope := uint32(d)
	if num == 424 && scope != 0 && scope != thread && scope != threadGroup && scope != processGroup {
		return -22
	}
	if num == 438 && uint32(c) != 0 {
		return -22
	}
	var target *task
	switch {
	case num == 424 && int32(fd) == -10000: // PIDFD_SELF_THREAD
		target = t
		if scope == 0 {
			scope = thread
		}
	case num == 424 && int32(fd) == -10001: // PIDFD_SELF_THREAD_GROUP
		target = t.leader()
	default:
		f := t.fds[int(int32(fd))]
		if f == nil || f.pidfd == 0 {
			return -9
		}
		target = t.tasks[f.pidfd]
		if scope == 0 && f.flags&0x80 != 0 {
			scope = thread
		}
	}
	if target == nil {
		return -3
	}
	if num == 438 {
		if !t.landlockTrace(target) {
			return -1
		}
		source := target.fds[int(int32(b))]
		if source == nil {
			return -9
		}
		return t.addfd(source, 0, true)
	}
	if uint32(b) > 64 {
		return -22
	}
	sig := int(uint32(b))
	info := signalInfo{PID: uint32(t.tgid()), UID: t.UID}
	if scope == thread {
		info.Code = -6 // SI_TKILL
	}
	if c != 0 {
		var buf [128]byte
		if !t.Read(c, buf[:]) {
			return -14
		}
		if le.Uint32(buf[:]) != uint32(b) {
			return -22
		}
		info.Errno, info.Code = int32(le.Uint32(buf[4:])), int32(le.Uint32(buf[8:]))
		if (target.ID != t.ID || scope == processGroup) && (info.Code >= 0 || info.Code == -6) {
			return -1
		}
		info.PID = le.Uint32(buf[16:])
		info.UID = le.Uint32(buf[20:])
		info.Value = le.Uint64(buf[24:])
	}
	if scope == processGroup {
		return t.sendGroupSignal(target.ID, sig, info)
	}
	if !t.landlockSignal(target) {
		return -1
	}
	if sig != 0 {
		if scope != thread {
			target = target.signalTarget(sig)
		}
		target.queueSignal(sig, info)
	}
	return 0
}

func (t *task) cloneProcess(flags, sp, ptid, tls, ctid, pidptr uint64) int64 {
	if t.UID != 0 && t.Limits != nil {
		var n uint64
		for _, p := range t.tasks {
			if t.UID == p.UID && !p.Exited {
				n++
			}
		}
		if n >= t.limit(6)[0] {
			return -11
		}
	}
	if flags&0x10000 != 0 && flags&0x800 == 0 || flags&0x800 != 0 && flags&0x100 == 0 {
		return -22
	}
	if flags&0x1000 == 0 {
		return t.clone(flags, sp, ptid, tls, ctid)
	}
	if flags&0x100000 != 0 && ptid == pidptr {
		return -22
	}
	if !t.writable(pidptr, 4) {
		return -14
	}
	if t.freeFD(0) < 0 {
		return -24
	}
	id := t.clone(flags, sp, ptid, tls, ctid)
	if id < 0 {
		return id
	}
	fd := t.addfd(&file{name: "anon_inode:[pidfd]", pidfd: int(id), flags: 2}, 0, true)
	t.Put32(pidptr, uint32(fd))
	return id
}

func (t *task) writable(ptr, size uint64) bool {
	if !memory.Valid(ptr, size) {
		return false
	}
	for pos := memory.Down(ptr); pos < ptr+size; pos += memory.PageSize {
		prot, _, ok := t.Mapping(pos)
		if !ok || prot&memory.Write == 0 {
			return false
		}
	}
	return true
}

// Linux accepts later versions of extensible structures when new fields are zero.
func (t *task) readStruct(ptr, size, minimum uint64, dst []byte) int64 {
	if size < minimum {
		return -22
	}
	if size > 4096 {
		return -7
	}
	if !t.Read(ptr, dst[:min(size, uint64(len(dst)))]) {
		return -14
	}
	if size > uint64(len(dst)) {
		tail := make([]byte, int(size)-len(dst))
		if !t.Read(ptr+uint64(len(dst)), tail) {
			return -14
		}
		if len(bytes.Trim(tail, "\x00")) > 0 {
			return -7
		}
	}
	return 0
}

const cloneClearSighand = 1 << 32

func (t *task) clone3(ptr, size uint64) int64 {
	var b [88]byte
	if err := t.readStruct(ptr, size, 64, b[:]); err != 0 {
		return err
	}
	flags, exitSignal := le.Uint64(b[:]), le.Uint64(b[32:])
	if flags&0x4000ff != 0 || exitSignal > 64 || exitSignal != 0 && flags&0x18000 != 0 {
		return -22
	}
	if flags&cloneClearSighand != 0 && flags&0x800 != 0 {
		return -22
	}
	if flags&^(cloneClearSighand|0xffffffff) != 0 || le.Uint64(b[72:]) != 0 {
		return -95
	}
	stack, n := le.Uint64(b[40:]), le.Uint64(b[48:])
	if (stack == 0) != (n == 0) || !memory.Valid(stack, n) {
		return -22
	}
	return t.cloneProcess(flags|exitSignal, stack+n, le.Uint64(b[24:]), le.Uint64(b[56:]), le.Uint64(b[16:]), le.Uint64(b[8:]))
}

type ioVector struct{ addr, size uint64 }

func (t *task) vectors(ptr, count uint64) ([]ioVector, int64) {
	return t.copyVectors(ptr, count, false)
}

func (t *task) copyVectors(ptr, count uint64, keepEmpty bool) ([]ioVector, int64) {
	if count > 1024 {
		return nil, -22
	}
	vec := make([]ioVector, 0, count)
	var raw [16]byte
	for i := range count {
		if !t.Read(ptr+16*i, raw[:]) {
			return nil, -14
		}
		n := le.Uint64(raw[8:])
		if int64(n) < 0 {
			return nil, -22
		}
		if keepEmpty || n > 0 {
			vec = append(vec, ioVector{le.Uint64(raw[:]), n})
		}
	}
	return vec, 0
}

func (t *task) processVM(write bool, args [6]uint64) int64 {
	if args[5] != 0 {
		return -22
	}
	other := t.tasks[int(args[0])]
	if other == nil || other.Space == nil {
		return -3
	}
	if !t.landlockTrace(other) {
		return -1
	}
	local, err := t.vectors(args[1], args[2])
	if err != 0 {
		return err
	}
	remote, err := t.vectors(args[3], args[4])
	if err != 0 {
		return err
	}
	src, dst := other, t
	if write {
		src, dst = t, other
	}
	var total int64
	var buf [memory.PageSize]byte
	for len(remote) > 0 && len(local) > 0 {
		r, l := &remote[0], &local[0]
		n := min(r.size, l.size, memory.PageSize-(r.addr&memory.Mask), memory.PageSize-(l.addr&memory.Mask))
		// Linux pins the remote side even if the target shares our mm.
		from, to := r.addr, l.addr
		if write {
			from, to = to, from
		}
		if other.PinnableBytes(r.addr, n) != n || !src.Read(from, buf[:n]) || !dst.Write(to, buf[:n]) {
			if total == 0 {
				return -14
			}
			break
		}
		total += int64(n)
		l.addr += n
		r.addr += n
		l.size -= n
		r.size -= n
		if l.size == 0 {
			local = local[1:]
		}
		if r.size == 0 {
			remote = remote[1:]
		}
	}
	return total
}

func (t *task) groups(set bool, count, ptr uint64) int64 {
	if set && !t.hasCapability(capSetGID) {
		return -1
	}
	count = uint64(uint32(count))
	if int32(count) < 0 || set && count > 65536 {
		return -22
	}
	if set {
		data := make([]byte, count*4)
		if !t.Read(ptr, data) {
			return -14
		}
		groups := make([]uint32, count)
		for i := range groups {
			groups[i] = le.Uint32(data[4*i:])
			if groups[i] == ^uint32(0) {
				return -22
			}
		}
		slices.Sort(groups)
		t.Groups = groups
		return 0
	}
	groups := t.Groups
	if groups == nil {
		groups = []uint32{t.GID}
	}
	if count != 0 {
		if count < uint64(len(groups)) {
			return -22
		}
		for i, id := range groups {
			if !t.Put32(ptr+uint64(i)*4, id) {
				return -14
			}
		}
	}
	return int64(len(groups))
}

func (t *task) ioprio(set bool, which, who, value uint64) int64 {
	which, who = uint64(uint32(which)), uint64(uint32(who))
	if set {
		// Linux stores 3 class bits, 10 I/O hint bits and 3 level bits.
		value = uint64(uint16(value))
		class := value >> 13
		if class > 3 || class == 0 && value&7 != 0 {
			return -22
		}
		if class == 1 && !t.hasCapability(capSysAdmin) && !t.hasCapability(capSysNice) {
			return -1
		}
	}
	if which < 1 || which > 3 {
		return -22
	}
	if who == 0 {
		who = uint64([]int{0, t.ID, t.pgid(), int(t.UID)}[which])
	}
	best := -1
	for _, p := range t.tasks {
		if p.Exited || which == 1 && p.ID != int(who) || which == 2 && p.pgid() != int(who) || which == 3 && p.UID != uint32(who) {
			continue
		}
		if set {
			p.IOPriority = int(value)
		}
		if best < 0 || p.IOPriority < best {
			best = p.IOPriority
		}
	}
	if best < 0 {
		return -3
	}
	if set {
		return 0
	}
	return int64(best)
}

func (t *task) schedAttr(set bool, pid, ptr, size, flags uint64) int64 {
	if int32(pid) < 0 || ptr == 0 {
		return -22
	}
	pid, size, flags = uint64(uint32(pid)), uint64(uint32(size)), uint64(uint32(flags))
	var b [56]byte
	if set {
		if size != 0 {
			return -22
		}
		if !t.Read(ptr, b[:4]) {
			return -14
		}
		n := le.Uint32(b[:])
		if n == 0 {
			n = 48
		}
		err := t.readStruct(ptr, uint64(n), 48, b[:])
		if n < 48 || err == -7 {
			t.Put32(ptr, uint32(len(b)))
			return -7
		}
		if err != 0 {
			return err
		}
	} else if size < 48 || size > 4096 {
		return -22
	}
	p := t
	if pid != 0 {
		p = t.tasks[int(pid)]
	}
	if p == nil || p.Exited {
		return -3
	}
	if set {
		policy := le.Uint32(b[4:])
		if le.Uint64(b[8:]) != 0 || le.Uint32(b[20:]) != 0 || policy != 0 && policy != 3 && policy != 5 {
			return -22
		}
		nice := min(19, max(-20, int32(le.Uint32(b[16:]))))
		if !t.canRaiseNice(p, nice) {
			return -1
		}
		p.Nice = nice
		p.Policy = policy
		t.updatePI()
		return 0
	}
	if flags != 0 {
		return -22
	}
	size = min(size, uint64(len(b)))
	le.PutUint32(b[:], uint32(size))
	le.PutUint32(b[4:], p.Policy)
	le.PutUint32(b[16:], uint32(p.Nice))
	le.PutUint32(b[52:], 1024)
	return t.copyout(ptr, b[:size])
}

func (t *task) fileWriteSize(f *file, off int64, size uint64) (uint64, int64) {
	if size == 0 || t.Limits == nil || f.node == nil {
		return size, 0
	}
	limit := t.limit(1)[0]
	if limit == ^uint64(0) {
		return size, 0
	}
	info := f.node.Stat()
	if info.Mode&vfs.TypeMask != vfs.Regular {
		return size, 0
	}
	if f.flags&1024 != 0 {
		off = info.Size
	}
	if uint64(off) >= limit {
		t.signal(25)
		return 0, -27
	}
	return min(size, limit-uint64(off)), 0
}

func (t *task) checkCPULimit() {
	bounds, ok := t.Limits[0]
	if !ok {
		return
	}
	seconds := uint64(t.processCPU() / time.Second)
	if seconds >= bounds[1] {
		t.signal(9)
		return
	}
	if seconds >= bounds[0] {
		t.signalTarget(24).signal(24)
		bounds[0]++
		t.Limits[0] = bounds
	}
}

func (t *task) procLimits() []byte {
	resources := [...]struct{ label, unit string }{
		{"Max cpu time", "seconds"}, {"Max file size", "bytes"}, {"Max data size", "bytes"}, {"Max stack size", "bytes"},
		{"Max core file size", "bytes"}, {"Max resident set", "bytes"}, {"Max processes", "processes"}, {"Max open files", "files"},
		{"Max locked memory", "bytes"}, {"Max address space", "bytes"}, {"Max file locks", "locks"}, {"Max pending signals", "signals"},
		{"Max msgqueue size", "bytes"}, {"Max nice priority", ""}, {"Max realtime priority", ""}, {"Max realtime timeout", "us"},
	}
	format := func(n uint64) string {
		if n == ^uint64(0) {
			return "unlimited"
		}
		return strconv.FormatUint(n, 10)
	}
	b := []byte("Limit                     Soft Limit           Hard Limit           Units\n")
	for i, r := range resources {
		l := t.limit(uint64(i))
		b = fmt.Appendf(b, "%-25s %-20s %-20s %s\n", r.label, format(l[0]), format(l[1]), r.unit)
	}
	return b
}
