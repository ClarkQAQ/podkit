package linux

import "github.com/ClarkQAQ/podkit/internal/memory"

func (t *task) mappedRange(addr, n uint64) bool {
	if !memory.Valid(addr, n) || memory.Up(n)/memory.PageSize > t.MaxPages {
		return false
	}
	for a := addr; a < addr+n; a += memory.PageSize {
		if _, _, ok := t.Mapping(a); !ok {
			return false
		}
	}
	return true
}

// Guest pages do not swap. Locks control residency and discard in this address space.
func (t *task) lockRange(addr, n uint64, lock, onFault bool) int64 {
	if n == 0 {
		return 0
	}
	if !memory.Valid(addr, n) {
		return -12
	}
	end := memory.Up(addr + n)
	addr = memory.Down(addr)
	if !t.mappedRange(addr, end-addr) {
		return -12
	}
	if lock {
		count := uint64(len(t.Locked))
		for a := addr; a < end; a += memory.PageSize {
			if f, _ := t.SecretAt(a); f != nil {
				return -12
			}
			if !t.Locked[a] {
				count++
			}
		}
		if count*memory.PageSize > t.limit(8)[0] {
			return -12
		}
		if t.Locked == nil {
			t.Locked = make(map[uint64]bool)
		}
	}
	for a := addr; a < end; a += memory.PageSize {
		if !lock {
			delete(t.Locked, a)
			continue
		}
		if !onFault && !t.Populate(a) {
			return -12
		}
		t.Locked[a] = true
	}
	return 0
}

func (t *task) memoryLock(num, a, b, c uint64) int64 {
	switch num {
	case 228, 229:
		return t.lockRange(a, b, num == 228, false)
	case 284:
		if c&^1 != 0 {
			return -22
		}
		return t.lockRange(a, b, true, c != 0)
	case 230:
		if a&3 == 0 || a&^7 != 0 {
			return -22
		}
		if a&1 != 0 {
			if t.CommittedPages()*memory.PageSize > t.limit(8)[0] {
				return -12
			}
			// Faulting stack pages splits their reservations.
			reserved := append([]memory.Reservation(nil), t.Unpopulated()...)
			for addr := range t.AllPages {
				if err := t.lockRange(addr, memory.PageSize, true, a&4 != 0); err != 0 {
					return err
				}
			}
			for _, r := range reserved {
				if r.Prot != 0 {
					if err := t.lockRange(r.Start, r.End-r.Start, true, a&4 != 0); err != 0 {
						return err
					}
				}
			}
		}
		t.LockFuture = 0
		if a&2 != 0 {
			t.LockFuture = uint8(a)
		}
	case 231:
		t.Locked = nil
		t.LockFuture = 0
	}
	return 0
}

func validAdvice(advice uint64) bool {
	return advice <= 4 || advice >= 8 && advice <= 25 || advice >= 100 && advice <= 103
}

func (t *task) advise(addr, n, advice uint64) int64 {
	advice = uint64(uint32(advice))
	if addr&memory.Mask != 0 || int64(n) < 0 || !validAdvice(advice) {
		return -22
	}
	if n == 0 {
		return 0
	}
	if !memory.Valid(addr, n) {
		return -12
	}
	switch advice {
	case 4, 8, 9, 10, 18, 24, 102:
		if t.sealed(addr, n) {
			for a, p := range t.AllPages {
				if a >= addr && a < addr+n && p.Anonymous() && p.Prot&memory.Write == 0 && t.sealed(a, memory.PageSize) {
					return -1
				}
			}
		}
	}
	switch advice {
	case 4, 24: // MADV_DONTNEED, MADV_DONTNEED_LOCKED
		if advice == 4 {
			for a := range t.Locked {
				if a >= addr && a < addr+n {
					return -22
				}
			}
		}
		if !t.Discard(addr, n) {
			return -12
		}
	case 3, 22, 23: // MADV_WILLNEED, MADV_POPULATE_READ, MADV_POPULATE_WRITE
		if !t.mappedRange(addr, n) {
			return -12
		}
		for a := addr; a < addr+n; a += memory.PageSize {
			if _, guarded := t.Guards[a]; guarded {
				if advice != 3 {
					return -14
				}
				continue
			}
			if f, _ := t.SecretAt(a); f != nil {
				// MADV_POPULATE uses get_user_pages. WILLNEED is only a hint.
				if advice != 3 {
					return -22
				}
				continue
			}
			prot, _, _ := t.Mapping(a)
			if advice == 22 && prot&memory.Read == 0 || advice == 23 && prot&memory.Write == 0 {
				return -22
			}
			if !t.Populate(a) {
				return -12
			}
		}
	case 10, 11, 18, 19:
		end := memory.Up(addr + n)
		if !t.mappedSpan(addr, end) {
			return -12
		}
		if advice == 18 {
			for a, page := range t.AllPages {
				if a >= addr && a < end && (page.Shared || !page.Anonymous()) {
					return -22
				}
			}
		}
		t.SetForkAdvice(addr, end, advice >= 18, advice == 10 || advice == 18)
	case 102, 103:
		end := memory.Up(addr + n)
		if !t.mappedSpan(addr, end) {
			return -12
		}
		if advice == 102 {
			for a := range t.Locked {
				if a >= addr && a < end {
					return -22
				}
			}
		}
		if !t.SetGuard(addr, end, advice == 102) {
			return -12
		}
	case 0, 1, 2, 8, 9, 12, 13, 14, 15, 16, 17, 20, 21:
		if !t.mappedSpan(addr, memory.Up(addr+n)) {
			return -12
		}
		if advice == 9 {
			p := t.PageAt(addr)
			if p == nil || p.Anonymous() {
				return -22
			}
			if !p.Shared {
				return -13
			}
		}
		// Paging and huge page hints have no host-side effect.
	case 25:
		return -22 // no huge pages
	default:
		return -22
	}
	return 0
}

func (t *task) pidfdTask(fd int32) (*task, int64) {
	switch fd {
	case -10000: // PIDFD_SELF_THREAD
		return t, 0
	case -10001: // PIDFD_SELF_THREAD_GROUP
		return t.leader(), 0
	}
	f := t.fds[int(fd)]
	if f == nil || f.pidfd == 0 {
		return nil, -9
	}
	p := t.tasks[f.pidfd]
	if p == nil || p.ID != p.tgid() {
		return nil, -3
	}
	return p, 0
}

// mm_access(PTRACE_MODE_READ_FSCREDS) also allows perfmon_capable().
func (t *task) mayReadMemory(p *task) bool {
	const capSysPtrace, capPerfmon = 19, 38
	if t.hasCapability(capSysAdmin) || t.hasCapability(capPerfmon) {
		return true
	}
	if !t.landlockTrace(p) {
		return false
	}
	if t.hasCapability(capSysPtrace) {
		return true
	}
	uid, gid := t.ids(false).FS, t.ids(true).FS
	u, g := p.ids(false), p.ids(true)
	return uid == u.Real && uid == u.Effective && uid == u.Saved &&
		gid == g.Real && gid == g.Effective && gid == g.Saved &&
		p.PermittedCaps&^t.EffectiveCaps == 0
}

func (t *task) adviceVectors(ptr, count uint64) ([]ioVector, int64) {
	vec, err := t.copyVectors(ptr, uint64(uint32(count)), true)
	if err != 0 {
		return nil, err
	}
	// import_ubuf clamps the single segment before access_ok. Multi-segment
	// import_iovec checks each original length before capping the total.
	remaining := uint64(1<<31 - memory.PageSize)
	end := 0
	for i, v := range vec {
		if len(vec) == 1 {
			v.size = min(v.size, remaining)
		}
		if !memory.Valid(v.addr, v.size) {
			return nil, -14
		}
		vec[i].size = min(v.size, remaining)
		remaining -= vec[i].size
		if vec[i].size != 0 {
			end = i + 1
		}
	}
	return vec[:end], 0
}

func (t *task) processMrelease(fd, flags uint64) int64 {
	if uint32(flags) != 0 {
		return -22
	}
	p, err := t.pidfdTask(int32(fd))
	if err != 0 {
		return err
	}
	if p.Space == nil {
		for _, q := range t.tasks {
			if q.tgid() == p.tgid() && q.Space != nil {
				p = q
				break
			}
		}
	}
	if p.Space == nil {
		return -3
	}
	// A ptrace exit stop keeps the mm alive after group exit begins.
	for _, q := range t.tasks {
		if q.Space == p.Space && (q.Ptrace == nil || q.Ptrace.Stop != ptraceExitStop) {
			return -22
		}
	}
	p.sampleRSS()
	p.ReapPrivate()
	return 0
}

func (t *task) processMadvise(fd, ptr, count, advice, flags uint64) int64 {
	if uint32(flags) != 0 {
		return -22
	}
	vec, err := t.adviceVectors(ptr, count)
	if err != 0 {
		return err
	}
	p, err := t.pidfdTask(int32(fd))
	if err != 0 {
		return err
	}
	if p.Space == nil {
		return -3
	}
	remote := p.Space != t.Space
	if remote && !t.mayReadMemory(p) {
		return -13
	}
	advice = uint64(uint32(advice))
	if !validAdvice(advice) || remote && advice != 3 && advice != 20 && advice != 21 && advice != 25 {
		return -22
	}
	if remote && !t.hasCapability(capSysNice) {
		return -1
	}
	var total int64
	for i, v := range vec {
		// iov_iter_advance skips empty segments after the first.
		if i > 0 && v.size == 0 {
			continue
		}
		if err := p.advise(v.addr, v.size, advice); err != 0 {
			if total == 0 {
				return err
			}
			break
		}
		total += int64(v.size)
	}
	return total
}

// The VM exposes one NUMA node. Keep the policy mode, its flags and node 0.
const nodeZero = 1 << 16

func (t *task) nodeMask(ptr, bits uint64) (uint32, int64) {
	if ptr == 0 || bits == 0 {
		return 0, 0
	}
	if bits > memory.PageSize*8 {
		return 0, -22
	}
	var word [8]byte
	var mask uint32
	for i := uint64(0); i < bits; i += 64 {
		if !t.Read(ptr+i/8, word[:]) {
			return 0, -14
		}
		v := le.Uint64(word[:])
		if bits-i < 64 {
			v &= (uint64(1) << (bits - i)) - 1
		}
		if v > 1 || i > 0 && v != 0 {
			return 0, -22
		}
		if v != 0 {
			mask = nodeZero
		}
	}
	return mask, 0
}

func (t *task) parsePolicy(mode, ptr, bits uint64) (uint32, int64) {
	mask, err := t.nodeMask(ptr, bits)
	if err != 0 {
		return 0, err
	}
	if mode&0xc000 == 0xc000 || mode&^uint64(0xe007) != 0 {
		return 0, -22
	}
	switch mode & 7 {
	case 0, 4:
		if mask != 0 {
			return 0, -22
		}
	case 1:
	case 2, 3, 5, 6:
		if mask == 0 {
			return 0, -22
		}
	default:
		return 0, -22
	}
	return uint32(mode) | mask, 0
}

func (t *task) getPolicy(mode, mask, bits, addr, flags uint64) int64 {
	if flags&^7 != 0 || flags&4 != 0 && flags != 4 || addr != 0 && flags&2 == 0 {
		return -22
	}
	policy := t.MemoryPolicy
	if flags&2 != 0 {
		if _, _, ok := t.Mapping(addr); !ok {
			return -14
		}
		policy = t.NUMA[memory.Down(addr)]
	}
	if flags&1 != 0 {
		if flags&2 == 0 && policy&7 != 3 && policy&7 != 6 {
			return -22
		}
		policy = 0
	} else if flags == 4 {
		policy = nodeZero
	}
	if mode != 0 && !t.Put32(mode, policy&0xffff) {
		return -14
	}
	if mask != 0 {
		if bits == 0 || bits > memory.PageSize*8 {
			return -22
		}
		b := make([]byte, (bits+63)/64*8)
		if policy&nodeZero != 0 {
			b[0] = 1
		}
		return t.copyout(mask, b)
	}
	return 0
}

func (t *task) numa(num, a, b, c, d, e, f uint64) int64 {
	switch num {
	case 235: // mbind
		if a&memory.Mask != 0 || f&^7 != 0 {
			return -22
		}
		policy, err := t.parsePolicy(c, d, e)
		if err != 0 {
			return err
		}
		if !t.mappedRange(a, b) {
			return -14
		}
		if policy != 0 && t.NUMA == nil {
			t.NUMA = make(map[uint64]uint32)
		}
		for addr := a; addr < a+b; addr += memory.PageSize {
			if policy == 0 {
				delete(t.NUMA, addr)
			} else {
				t.NUMA[addr] = policy
			}
		}
	case 236:
		return t.getPolicy(a, b, c, d, e)
	case 237:
		policy, err := t.parsePolicy(a, b, c)
		if err != 0 {
			return err
		}
		t.MemoryPolicy = policy
	case 238, 239:
		p := t
		if a != 0 {
			p = t.tasks[int(a)]
		}
		if p == nil || p.Space == nil {
			return -3
		}
		if num == 238 {
			if _, err := t.nodeMask(c, b); err != 0 {
				return err
			}
			mask, err := t.nodeMask(d, b)
			if err != 0 {
				return err
			}
			if mask == 0 {
				return -22
			}
			return 0
		}
		if f&^6 != 0 {
			return -22
		}
		for i := range b {
			var raw [8]byte
			if !t.Read(c+8*i, raw[:]) {
				return -14
			}
			addr := le.Uint64(raw[:])
			if d != 0 {
				if !t.Read(d+4*i, raw[:4]) {
					return -14
				}
				if le.Uint32(raw[:]) != 0 {
					return -19
				}
			}
			status := int32(0)
			if _, _, ok := p.Mapping(addr); !ok {
				status = -14
			} else if page := p.PageAt(addr); page == nil || page.Data == nil {
				status = -2
			}
			if !t.Put32(e+4*i, uint32(status)) {
				return -14
			}
		}
	case 450:
		if a&memory.Mask != 0 || c != 0 || d != 0 {
			return -22
		}
		end := a + memory.Up(b)
		if end < a {
			return -22
		}
		if end == a {
			return 0
		}
		// set_mempolicy_home_node skips holes and VMAs with no policy.
		result := int64(-2)
		for addr, policy := range t.NUMA {
			if addr < a || addr >= end {
				continue
			}
			if mode := policy & 7; mode != 2 && mode != 5 {
				return -95
			}
			result = 0
		}
		return result
	}
	return 0
}
