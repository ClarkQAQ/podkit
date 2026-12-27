package linux

import (
	"slices"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

const (
	uffdAPI        = 0xc018aa3f
	uffdRegister   = 0xc020aa00
	uffdUnregister = 0x8010aa01
	uffdWake       = 0x8010aa02
	uffdCopy       = 0xc028aa03
	uffdZero       = 0xc020aa04
	uffdProtect    = 0xc018aa06

	uffdFlagWP      = 1
	uffdSigbus      = 1 << 7
	uffdThread      = 1 << 8
	uffdExact       = 1 << 11
	uffdUnpopulated = 1 << 13
	uffdFeatures    = uffdFlagWP | uffdSigbus | uffdThread | uffdExact | uffdUnpopulated
)

type pageWait struct {
	task        *task
	addr, flags uint64
	read        bool
}

// A descriptor remains bound to the creating address space when passed
// through fork or SCM_RIGHTS. COPY sources belong to the ioctl caller.
type userfault struct {
	space                 *memory.Space
	file                  *file
	userOnly, initialized bool
	features              uint64
	waiters               []pageWait
}

func (f *file) closeMemory() {
	if f.secret != nil {
		f.secret.Close()
	}
	if f.uffd != nil {
		f.uffd.close()
	}
}

func (t *task) userfaultfd(flags uint64) int64 {
	flags = uint64(uint32(flags))
	if flags&1 == 0 && !t.hasCapability(19) { // CAP_SYS_PTRACE
		return -1
	}
	if flags&^(cloexec|nonblock|1) != 0 {
		return -22
	}
	u := &userfault{space: t.Space, userOnly: flags&1 != 0}
	u.file = &file{name: "anon_inode:[userfaultfd]", uffd: u, flags: int(flags&nonblock) | 2}
	return t.addfd(u.file, 0, flags&cloexec != 0)
}

func (t *task) secretfd(flags uint64) int64 {
	flags = uint64(uint32(flags))
	if flags&^cloexec != 0 {
		return -22
	}
	if t.secretCharges == nil {
		t.secretCharges = make(map[uint32]*uint64)
	}
	if t.secretCharges[t.UID] == nil {
		t.secretCharges[t.UID] = new(uint64)
	}
	f := &file{name: "/secretmem (deleted)", flags: 2, secret: memory.NewSecret(t.secretCharges[t.UID])}
	return t.addfd(f, 0, flags&cloexec != 0)
}

func (u *userfault) pending() bool {
	for _, w := range u.waiters {
		if !w.read {
			return true
		}
	}
	return false
}

func (t *task) readFaults(f *file, ptr, n uint64) int64 {
	u := f.uffd
	if !u.initialized || n < 32 {
		return -22
	}
	var done uint64
	for i := range u.waiters {
		w := &u.waiters[i]
		if w.read {
			continue
		}
		addr := w.addr
		if u.features&uffdExact == 0 {
			addr = memory.Down(addr)
		}
		var tid uint64
		if u.features&uffdThread != 0 {
			tid = uint64(w.task.ID)
		}
		if t.words(ptr+done, 0x12, w.flags, addr, tid) != 0 {
			if done == 0 {
				return -14
			}
			break
		}
		w.read = true
		done += 32
		if n-done < 32 {
			break
		}
	}
	if done != 0 {
		return int64(done)
	}
	if f.flags&nonblock != 0 {
		return -11
	}
	return t.block()
}

func (u *userfault) wake(start, n uint64, target *task) {
	var last *task
	u.waiters = slices.DeleteFunc(u.waiters, func(w pageWait) bool {
		if target != nil && target != w.task || w.addr-start >= n {
			return false
		}
		w.task.faultWait = nil
		w.task.waiting = false
		last = w.task
		notifyReady(w.task.Kernel.ready)
		return true
	})
	if last != nil && len(u.file.watchers) != 0 {
		last.updateEdges(u.file)
	}
}

func (t *task) cancelPageWait() {
	if t.faultWait != nil {
		t.faultWait.wake(0, memory.Limit, t)
	}
}

func (u *userfault) Unmapped(addr uint64) {
	u.wake(addr, memory.PageSize, nil)
}

func (u *userfault) close() {
	for a, tr := range u.space.Traps {
		if tr.Owner == u {
			delete(u.space.Traps, a)
		}
	}
	if len(u.space.Traps) == 0 {
		u.space.Traps = nil
	}
	u.space.Version++
	u.wake(0, memory.Limit, nil)
}

func (u *userfault) handlesKernelFault() bool {
	return u != nil && !u.userOnly && u.features&uffdSigbus == 0
}

// Called after the instruction leaves the interpreter with its PC unchanged.
// A read consumes an event, not the wait. DONTWAKE keeps that task asleep.
func (t *task) handlePageFault(kernel bool) bool {
	if t.Space == nil || t.FaultAccess == 0 {
		return false
	}
	addr, access := t.Fault, t.FaultAccess
	t.FaultAccess = 0
	t.UserMode = false
	tr := t.Traps[memory.Down(addr)]
	u, _ := tr.Owner.(*userfault)
	if u == nil {
		if f, _ := t.SecretAt(addr); f == nil {
			return false
		}
	}
	if kernel && !u.handlesKernelFault() {
		return false
	}
	if u == nil || u.features&uffdSigbus != 0 {
		if t.Actions[7][0] > 1 && t.Mask&(1<<6) == 0 {
			t.queueSignal(7, signalInfo{Code: 2, PID: uint32(addr), UID: uint32(addr >> 32)})
		} else {
			t.fatalSignal(7)
		}
		return true
	}
	var flags uint64
	if access == memory.Write {
		flags = 1
		if tr.Protected && (!tr.Missing || t.PageAt(addr).Data != nil) {
			flags |= 2
		}
	}
	u.waiters = append(u.waiters, pageWait{task: t, addr: addr, flags: flags})
	t.faultWait = u
	t.waiting = true
	return true
}

func (t *task) faultIOCTL(u *userfault, req, ptr uint64) int64 {
	if !u.initialized && req != uffdAPI {
		return -22
	}
	var raw [32]byte
	var size int
	switch req {
	case uffdAPI, uffdRegister, uffdZero, uffdProtect:
		size = 24
	case uffdUnregister, uffdWake:
		size = 16
	case uffdCopy:
		size = 32
	default:
		return -22
	}
	if !t.Read(ptr, raw[:size]) {
		return -14
	}
	start, n, mode := le.Uint64(raw[:]), le.Uint64(raw[8:]), le.Uint64(raw[16:])
	if req == uffdAPI {
		if start != 0xaa || n&^uffdFeatures != 0 || u.initialized {
			if t.words(ptr, 0, 0, 0) != 0 {
				return -14
			}
			if start == 0xaa && n&2 != 0 && !t.hasCapability(19) {
				return -1
			}
			return -22
		}
		if t.words(ptr, 0xaa, uffdFeatures, 1<<63|3) != 0 {
			return -14
		}
		u.features, u.initialized = n, true
		return 0
	}
	s := u.space
	if s.Pages == nil {
		return -12
	}
	var src uint64
	if req == uffdCopy {
		src, n, mode = n, mode, le.Uint64(raw[24:])
		if !memory.Valid(src, n) {
			return -22
		}
	}
	if n == 0 || (start|n)&memory.Mask != 0 || !memory.Valid(start, n) {
		return -22
	}
	if req == uffdWake {
		u.wake(start, n, nil)
		return 0
	}
	if n/memory.PageSize > s.MaxPages {
		return -22
	}
	if req == uffdCopy || req == uffdZero {
		if mode&^3 != 0 || req == uffdZero && mode&2 != 0 {
			return -22
		}
		return t.fillFault(u, ptr+uint64(size), start, src, n, mode, req == uffdCopy)
	}
	if req == uffdRegister && (mode == 0 || mode&^3 != 0) || req == uffdProtect && (mode&^3 != 0 || mode == 3) {
		return -22
	}
	for a := start; a < start+n; a += memory.PageSize {
		p := s.PageAt(a)
		if p == nil || !p.Anonymous() {
			return -22
		}
		tr := s.Traps[a]
		if tr.Owner != nil && tr.Owner != u {
			return -16
		}
		if req == uffdProtect && !tr.WP {
			return -22
		}
	}
	if req == uffdRegister {
		mask := uint64(1<<2 | 1<<3 | 1<<4)
		if mode&2 != 0 {
			mask |= 1 << 6
		}
		if !t.Put64(ptr+24, mask) {
			return -14
		}
		if s.Traps == nil {
			s.Traps = make(map[uint64]memory.Trap)
		}
	}
	for a := start; a < start+n; a += memory.PageSize {
		tr := s.Traps[a]
		switch req {
		case uffdRegister:
			s.Traps[a] = memory.Trap{Owner: u, Missing: mode&1 != 0, WP: mode&2 != 0, Protected: mode&2 != 0 && tr.Protected}
		case uffdUnregister:
			delete(s.Traps, a)
		case uffdProtect:
			tr.Protected = mode&1 != 0 && (s.PageAt(a).Data != nil || u.features&uffdUnpopulated != 0)
			s.Traps[a] = tr
		}
	}
	s.Version++
	if len(s.Traps) == 0 {
		s.Traps = nil
	}
	if req == uffdUnregister || req == uffdProtect && mode == 0 {
		u.wake(start, n, nil)
	}
	return 0
}

func (t *task) fillFault(u *userfault, out, start, src, n, mode uint64, copyPage bool) int64 {
	s := u.space
	var data [memory.PageSize]byte
	var done uint64
	var result int64
	for done < n {
		a := start + done
		tr := s.Traps[a]
		if tr.Owner != u {
			result = -2
			break
		}
		if mode&2 != 0 && !tr.WP {
			result = -22
			break
		}
		if p := s.PageAt(a); p != nil && p.Data != nil {
			result = -17
			break
		}
		if copyPage && !t.Read(src+done, data[:]) {
			result = -14
			break
		}
		if !s.Load(a, data[:]) {
			result = -12
			break
		}
		if mode&2 != 0 {
			tr.Protected = true
			s.Traps[a] = tr
			s.Version++
		}
		done += memory.PageSize
	}
	if done > 0 {
		result = int64(done)
		if mode&1 == 0 {
			u.wake(start, done, nil)
		}
	}
	if !t.Put64(out, uint64(result)) {
		return -14
	}
	if result < 0 {
		return result
	}
	if done < n {
		return -11
	}
	return 0
}
