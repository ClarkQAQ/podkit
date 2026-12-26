package linux

import "time"

const (
	futexWaitersBit = 1 << 31
	futexOwnerDied  = 1 << 30
	futexOwnerMask  = futexOwnerDied - 1
)

func (t *task) effectiveNice() int32 {
	if t.Policy == 5 { // SCHED_IDLE
		return 31 - t.PIBoost
	}
	return t.Nice - t.PIBoost
}

func (t *task) piOwner() *task {
	if t.Exited || t.Woken || len(t.Futexes) == 0 || !t.Futexes[0].PI {
		return nil
	}
	word, err := t.futexWord(t.Futexes[0].Addr)
	if err != 0 {
		return nil
	}
	return t.tasks[int(word&futexOwnerMask)]
}

func (t *task) piCycle(owner *task) bool {
	for n := len(t.tasks); owner != nil && n > 0; n-- {
		if owner == t {
			return true
		}
		owner = owner.piOwner()
	}
	return owner != nil
}

// Recompute inheritance when a PI wait changes. The scheduler's hot path
// only needs the cached boost, and the guest-visible nice value is unchanged.
func (k *Kernel) updatePI() {
	blocked := make(map[*task]*task)
	for _, p := range k.tasks {
		p.PIBoost = 0
		if owner := p.piOwner(); owner != nil && !owner.Exited {
			blocked[p] = owner
		}
	}
	for range len(blocked) {
		changed := false
		for p, owner := range blocked {
			if d := owner.effectiveNice() - p.effectiveNice(); d > 0 {
				owner.PIBoost += d
				changed = true
			}
		}
		if !changed {
			break
		}
	}
}

func (t *task) robustList(num, arg, ptr, size uint64) int64 {
	const headSize = 24
	if num == 99 {
		if ptr != headSize {
			return -22
		}
		t.RobustList = arg
		return 0
	}
	other := t
	if int32(arg) != 0 {
		other = t.tasks[int(int32(arg))]
		if other == nil || other.Exited {
			return -3
		}
	}
	if !t.Put64(size, headSize) || !t.Put64(ptr, other.RobustList) {
		return -14
	}
	return 0
}

func (t *task) releaseRobust() {
	head := t.RobustList
	t.RobustList = 0
	var buf [24]byte
	if !t.Read(head, buf[:]) {
		return
	}
	next, offset, pending := le.Uint64(buf[:]), le.Uint64(buf[8:]), le.Uint64(buf[16:])
	// The low bit tags PI entries. list_op_pending may also be linked.
	for n := 0; n < 2048 && next&^1 != head && next != 0; n++ {
		node := next &^ 1
		if node != pending&^1 {
			t.ownerDied(node+offset, next&1 != 0, false)
		}
		next = t.Uint64(node)
	}
	if pending != 0 {
		t.ownerDied((pending&^1)+offset, pending&1 != 0, true)
	}
}

func (t *task) ownerDied(addr uint64, pi, pending bool) {
	word, err := t.futexWord(addr)
	if err != 0 {
		return
	}
	if word&futexOwnerMask == uint32(t.ID) {
		if pi {
			t.handoffPI(addr, false, true)
			return
		}
		if !t.Put32(addr, word&futexWaitersBit|futexOwnerDied) || word&futexWaitersBit == 0 {
			return
		}
	} else if !pending || word&futexOwnerMask != 0 {
		return
	}
	if t.wakeFutex(addr, false, 1, futexAll) == 0 {
		t.wakeFutex(addr, true, 1, futexAll)
	}
}

func (t *task) clearRobustPending(ptr, flags uint64) bool {
	if flags&futexRobustList32 != 0 {
		return t.Put32(ptr, 0)
	}
	if t.Put64(ptr, 0) {
		return true
	}
	if ptr == t.RobustList+16 {
		t.RobustList = 0
	}
	return false
}

func (t *task) futexPI(addr uint64, private bool, op uint32, deadline time.Time) int64 {
	word, err := t.futexKeyWord(addr, private)
	if err != 0 {
		return err
	}
	owner := int(word & futexOwnerMask)
	if op == 7 {
		if owner != t.ID {
			return -1
		}
		return t.handoffPI(addr, private, false)
	}
	if owner == t.ID {
		return -35
	}
	if owner == 0 {
		if !t.Put32(addr, word&futexOwnerDied|uint32(t.ID)) {
			return -14
		}
		return 0
	}
	if t.tasks[owner] == nil || t.tasks[owner].Exited {
		return -3
	}
	if op == 8 {
		return -11
	}
	if t.piCycle(t.tasks[owner]) {
		return -35
	}
	if !t.Put32(addr, word|futexWaitersBit) {
		return -14
	}
	return t.waitFutex([]futexWait{{Addr: addr, Mask: futexAll, Private: private, PI: true}}, deadline)
}

func (t *task) handoffPI(addr uint64, private, died bool) int64 {
	var next *task
	var word uint32
	if died {
		word = futexOwnerDied
	}
	for other, i := range t.futexWaiters(addr, private, futexAll) {
		if !other.Futexes[i].PI {
			return -22
		}
		if next != nil {
			word |= futexWaitersBit
		}
		if next == nil || other.effectiveNice() < next.effectiveNice() {
			next = other
		}
	}
	if next == nil && died && !private {
		return t.handoffPI(addr, true, true)
	}
	if next != nil {
		word |= uint32(next.ID)
	}
	if !t.Put32(addr, word) {
		return -14
	}
	if next != nil {
		next.Woken = true
		next.FutexResult = 0
		t.updatePI()
	}
	return 0
}
