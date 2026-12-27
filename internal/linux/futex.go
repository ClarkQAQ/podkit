package linux

import (
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

const (
	futexAll          = 0xffffffff
	futexNUMA         = 4
	futexMPol         = 8
	futex2Options     = futexPrivate | futexNUMA | futexMPol
	futexPrivate      = 128
	futexRealtime     = 256
	futexRobustUnlock = 512
	futexRobustList32 = 1024
)

type futexWait struct {
	Addr      uint64
	Mask      uint32
	Private   bool
	PI        bool
	RequeuePI uint64
}

// PodKit exposes a single NUMA node. FUTEX2_NUMA stores the selected node
// in the word following the lock, even when the call finds no waiters.
func (t *task) futexNode(addr uint64) int64 {
	if addr&7 != 0 {
		return -22
	}
	node, err := t.futexWord(addr + 4)
	if err != 0 {
		return err
	}
	switch node {
	case 0:
	case futexAll:
		if !t.Put32(addr+4, 0) {
			return -14
		}
	default:
		return -22
	}
	return 0
}

func (t *task) futexWord(addr uint64) (uint32, int64) {
	if addr&3 != 0 {
		return 0, -22
	}
	var b [4]byte
	if !t.Read(addr, b[:]) {
		return 0, -14
	}
	return le.Uint32(b[:]), 0
}

// A shared futex key requires get_user_pages_fast, even for a local wake.
func (t *task) futexKeyWord(addr uint64, private bool) (uint32, int64) {
	if !private && addr&3 == 0 && t.PinnableBytes(addr, 4) != 4 {
		return 0, -14
	}
	return t.futexWord(addr)
}

// Non-private futexes on MAP_SHARED pages are keyed by backing page and
// offset. Fork and independent file mappings may use different addresses.
func (t *task) sameFutex(addr uint64, other *task, w futexWait, private bool) bool {
	if w.Private != private {
		return false
	}
	if t.Space == other.Space && addr == w.Addr {
		return true
	}
	if private || (addr^w.Addr)&memory.Mask != 0 {
		return false
	}
	a, b := t.PageAt(addr), other.PageAt(w.Addr)
	return a != nil && b != nil && a.Shared && b.Shared && a.Data != nil && a.Data == b.Data
}

func (t *task) requeueAddr(addr uint64, other *task) uint64 {
	if other.Space != t.Space {
		if p := t.PageAt(addr); p != nil && p.Shared && p.Data != nil {
			for base, page := range other.Pages {
				if page.Shared && page.Data == p.Data {
					return base + (addr & memory.Mask)
				}
			}
		}
	}
	return addr
}

func (t *task) futexWaiters(addr uint64, private bool, mask uint32) func(func(*task, int) bool) {
	return func(yield func(*task, int) bool) {
		for _, other := range t.tasks {
			if other.Exited || other.Woken {
				continue
			}
			for i, w := range other.Futexes {
				if w.Mask&mask != 0 && t.sameFutex(addr, other, w, private) {
					if !yield(other, i) {
						return
					}
					break
				}
			}
		}
	}
}

func (t *task) wakeFutex(addr uint64, private bool, count int32, mask uint32) int64 {
	if addr&3 != 0 || mask == 0 {
		return -22
	}
	if !private {
		if _, err := t.futexKeyWord(addr, private); err != 0 {
			return err
		}
	}
	var n int32
	for other, i := range t.futexWaiters(addr, private, mask) {
		if n == count {
			break
		}
		if other.Futexes[i].PI {
			return -22
		}
		other.Woken = true
		other.FutexResult = int64(i)
		n++
	}
	return int64(n)
}

// Linux validates the timeout before touching the futex word, but a
// mismatched value takes precedence over an already expired deadline.
func (t *task) futexDeadline(ptr uint64, clock int64) (time.Time, int64) {
	if ptr == 0 {
		return time.Time{}, 0
	}
	if clock != -1 && clock != 0 && clock != 1 {
		return time.Time{}, -22
	}
	var buf [16]byte
	if !t.Read(ptr, buf[:]) {
		return time.Time{}, -14
	}
	delay, ok := timerDuration(buf[:], time.Nanosecond)
	if !ok {
		return time.Time{}, -22
	}
	switch clock {
	case 0:
		delay -= time.Duration(t.realtime())
	case 1:
		return t.started.Add(delay), 0
	}
	return time.Now().Add(delay), 0
}

func (t *task) waitFutex(waits []futexWait, deadline time.Time) int64 {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return -110
	}
	t.Until = deadline
	t.Futexes = waits
	if waits[0].PI {
		t.updatePI()
	}
	return t.blockOnEvent()
}

func (t *task) clearFutex() {
	pi := len(t.Futexes) != 0 && t.Futexes[0].PI && !t.Woken
	t.Futexes = nil
	t.Woken = false
	if pi {
		t.updatePI()
	}
}

func (t *task) futex(num uint64, args [6]uint64) int64 {
	addr, flags, val, arg, to, mask := args[0], args[1], args[2], args[3], args[4], args[5]
	op := uint32(flags) &^ (futexPrivate | futexRealtime | futexRobustUnlock | futexRobustList32)
	legacyWait := num == 98 && (op == 0 || op == 6 || op == 9 || op == 11 || op == 13)
	if len(t.Futexes) != 0 && (num == 449 || num == 455 || legacyWait) {
		if t.Woken {
			t.clearFutex()
			t.Until = time.Time{}
			return t.FutexResult
		}
		if !t.Until.IsZero() && t.timeout(0) {
			t.clearFutex()
			return -110
		}
		return t.blockOnEvent()
	}
	if num == 449 || num == 456 {
		return t.futexVector(num, addr, uint64(uint32(flags)), uint64(uint32(val)), arg, to)
	}
	var deadline time.Time
	var err int64
	if num == 454 || num == 455 {
		arg = uint64(uint32(arg))
		if arg&^futex2Options != 2 || flags > futexAll || num == 455 && val > futexAll {
			return -22
		}
		if num == 455 {
			deadline, err = t.futexDeadline(to, int64(uint32(mask)))
			if err != 0 {
				return err
			}
			op, flags, mask, val = 9, arg, val, flags
		} else {
			mask = flags
		}
		if mask == 0 {
			return -22
		}
		if arg&futexNUMA != 0 {
			if err := t.futexNode(addr); err != 0 {
				return err
			}
		}
		if num == 454 {
			return t.wakeFutex(addr, arg&futexPrivate != 0, int32(val), uint32(mask))
		}
	} else {
		if legacyWait {
			clock := int64(1)
			if op == 0 {
				clock = -1
			} else if op == 6 || flags&futexRealtime != 0 {
				clock = 0
			}
			deadline, err = t.futexDeadline(arg, clock)
			if err != 0 {
				return err
			}
		}
		if flags&futexRealtime != 0 && op != 9 && op != 11 && op != 13 {
			return -38
		}
		if flags&futexRobustUnlock != 0 && op != 1 && op != 10 && op != 7 {
			return -38
		}
	}
	private := flags&futexPrivate != 0
	switch op {
	case 0, 9, 11:
		w := futexWait{Addr: addr, Private: private, Mask: futexAll}
		switch op {
		case 9:
			w.Mask = uint32(mask)
			if w.Mask == 0 {
				return -22
			}
		case 11:
			if addr == to || to&3 != 0 {
				return -22
			}
			if !private && t.PinnableBytes(to, 4) != 4 {
				return -14
			}
			w.RequeuePI = to
		}
		got, err := t.futexKeyWord(addr, private)
		if err != 0 {
			return err
		}
		if got != uint32(val) {
			return -11
		}
		return t.waitFutex([]futexWait{w}, deadline)
	case 1, 10:
		if op == 1 {
			mask = futexAll
		}
		if flags&futexRobustUnlock != 0 {
			if addr&3 != 0 || uint32(mask) == 0 {
				return -22
			}
			if !private && t.PinnableBytes(addr, 4) != 4 {
				return -14
			}
			if !t.Put32(addr, 0) || !t.clearRobustPending(to, flags) {
				return -14
			}
		}
		// Legacy FUTEX_WAKE wakes at least one waiter, unlike futex_wake(2).
		return t.wakeFutex(addr, private, max(1, int32(val)), uint32(mask))
	case 3, 4, 12:
		return t.requeueFutex(addr, to, private, int32(val), int32(arg), op, uint32(mask))
	case 5:
		return t.futexWakeOp(addr, to, private, int32(val), int32(arg), uint32(mask))
	case 6, 7, 8, 13:
		result := t.futexPI(addr, private, op, deadline)
		if op == 7 && result == 0 && flags&futexRobustUnlock != 0 && !t.clearRobustPending(to, flags) {
			return -14
		}
		return result
	}
	return -38
}

func (t *task) futexVector(num, ptr, count, flags, arg, clock uint64) int64 {
	requeue := num == 456
	n := count
	if requeue {
		n = 2
	}
	if ptr == 0 || n == 0 || n > 128 || requeue && count != 0 || !requeue && flags != 0 {
		return -22
	}
	var deadline time.Time
	if !requeue && arg != 0 {
		var err int64
		deadline, err = t.futexDeadline(arg, int64(uint32(clock)))
		if err != 0 {
			return err
		}
	}
	waits := make([]futexWait, n)
	var expected [128]uint32
	var options [128]uint8
	for i := range waits {
		var v [24]byte
		if !t.Read(ptr+uint64(i)*24, v[:]) {
			return -14
		}
		value, addr, f := le.Uint64(v[:]), le.Uint64(v[8:]), le.Uint64(v[16:])
		if f&^futex2Options != 2 || value > futexAll {
			return -22
		}
		waits[i] = futexWait{Addr: addr, Mask: futexAll, Private: f&futexPrivate != 0}
		expected[i] = uint32(value)
		options[i] = uint8(f)
	}
	if requeue && options[0] != options[1] {
		return -22
	}
	for i, w := range waits {
		if options[i]&futexNUMA != 0 {
			if err := t.futexNode(w.Addr); err != 0 {
				return err
			}
		}
	}
	if requeue {
		return t.requeueFutex(waits[0].Addr, waits[1].Addr, waits[0].Private, int32(flags), int32(arg), 4, expected[0])
	}
	for i, w := range waits {
		got, err := t.futexKeyWord(w.Addr, w.Private)
		if err != 0 {
			return err
		}
		if got != expected[i] {
			return -11
		}
	}
	return t.waitFutex(waits, deadline)
}

func (t *task) requeueFutex(addr, to uint64, private bool, wake, move int32, op, cmp uint32) int64 {
	pi := op == 12
	if wake < 0 || move < 0 || to&3 != 0 || pi && (wake != 1 || addr == to) {
		return -22
	}
	got, err := t.futexKeyWord(addr, private)
	if err != 0 {
		return err
	}
	if op != 3 && got != cmp {
		return -11
	}
	lock, err := t.futexKeyWord(to, private)
	if err != 0 {
		return err
	}
	if pi {
		defer t.updatePI()
	}
	var n int64
	for other, i := range t.futexWaiters(addr, private, futexAll) {
		if wake == 0 && move == 0 {
			break
		}
		w := &other.Futexes[i]
		if w.PI || pi != (w.RequeuePI != 0) {
			return -22
		}
		if pi {
			if !t.sameFutex(to, other, futexWait{Addr: w.RequeuePI, Private: private}, private) {
				return -22
			}
			if owner := t.tasks[int(lock&futexOwnerMask)]; owner != nil && other.piCycle(owner) {
				return -35
			}
			if lock&futexOwnerMask == 0 {
				lock |= uint32(other.ID)
			} else {
				lock |= futexWaitersBit
			}
			if !t.Put32(to, lock) {
				return -14
			}
			w.PI, w.RequeuePI = true, 0
		}
		if wake > 0 && (!pi || lock&futexOwnerMask == uint32(other.ID)) {
			other.Woken = true
			other.FutexResult = int64(i)
		} else {
			w.Addr = t.requeueAddr(to, other)
		}
		if wake > 0 {
			wake--
		} else {
			move--
		}
		n++
	}
	return n
}

func (t *task) futexWakeOp(addr, to uint64, private bool, first, second int32, code uint32) int64 {
	if addr&3 != 0 {
		return -22
	}
	if !private && t.PinnableBytes(addr, 4) != 4 {
		return -14
	}
	old, err := t.futexKeyWord(to, private)
	if err != 0 {
		return err
	}
	// FUTEX_OP packs two signed twelve-bit operands.
	arg, cmp := uint32(int32(code<<8)>>20), int32(code<<20)>>20
	if code>>31 != 0 {
		arg = 1 << (arg & 31)
	}
	var next uint32
	switch code >> 28 & 7 {
	case 0:
		next = arg
	case 1:
		next = old + arg
	case 2:
		next = old | arg
	case 3:
		next = old &^ arg
	case 4:
		next = old ^ arg
	default:
		return -38
	}
	v := int32(old)
	conditions := [...]bool{v == cmp, v != cmp, v < cmp, v <= cmp, v > cmp, v >= cmp}
	op := code >> 24 & 15
	if op >= uint32(len(conditions)) {
		return -38
	}
	if !t.Put32(to, next) {
		return -14
	}
	n := t.wakeFutex(addr, private, first, futexAll)
	if n >= 0 && conditions[op] {
		m := t.wakeFutex(to, private, second, futexAll)
		if m < 0 {
			return m
		}
		n += m
	}
	return n
}
