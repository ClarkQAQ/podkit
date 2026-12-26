package linux

import (
	"math"
	"math/bits"
	"time"
)

type intervalTimer struct {
	Clock              int32
	Absolute           bool
	Interval, Deadline time.Duration
}

type signalFD struct{ Mask uint64 }

func (t *task) timerfdCreate(clock, flags uint64) int64 {
	switch int32(clock) {
	case 0, 1, 7, 8, 9: // realtime, monotonic, boottime and alarm variants
	default:
		return -22
	}
	if flags & ^uint64(nonblock|cloexec) != 0 {
		return -22
	}
	f := &file{name: "anon_inode:[timerfd]", flags: int(flags)&nonblock | 2, timer: &intervalTimer{Clock: int32(clock)}}
	return t.addfd(f, 0, flags&cloexec != 0)
}

// Relative timers and absolute monotonic timers use the guest uptime, which
// resumes with the snapshot. Absolute realtime deadlines track the wall clock.
func (f *intervalTimer) now(k *Kernel) time.Duration {
	if f.Absolute && (f.Clock == 0 || f.Clock == 8) {
		return time.Duration(time.Now().UnixNano())
	}
	return time.Since(k.started)
}

func addDuration(a, b time.Duration) time.Duration {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

func timerDuration(b []byte, unit time.Duration) (time.Duration, bool) {
	sec, fraction := int64(le.Uint64(b)), le.Uint64(b[8:])
	if sec < 0 || fraction >= uint64(time.Second/unit) {
		return 0, false
	}
	if sec > math.MaxInt64/int64(time.Second) {
		return math.MaxInt64, true
	}
	return addDuration(time.Duration(sec)*time.Second, time.Duration(fraction)*unit), true
}

func (t *task) readTimerSpec(ptr uint64, unit time.Duration) (interval, value time.Duration, err int64) {
	var spec [32]byte
	if !t.Read(ptr, spec[:]) {
		return 0, 0, -14
	}
	interval, validInterval := timerDuration(spec[:], unit)
	value, validValue := timerDuration(spec[16:], unit)
	if !validInterval || !validValue {
		return 0, 0, -22
	}
	return interval, value, 0
}

// Reading a timer consumes all elapsed periods. Polling and gettime only
// inspect the same state, so delayed reads preserve the full overrun count.
func (f *intervalTimer) state(k *Kernel) (ticks uint64, next, left time.Duration) {
	if f.Deadline == 0 {
		return 0, 0, 0
	}
	now := f.now(k)
	if now < f.Deadline {
		return 0, f.Deadline, f.Deadline - now
	}
	if f.Interval == 0 {
		return 1, 0, 0
	}
	late := now - f.Deadline
	left = f.Interval - late%f.Interval
	return 1 + uint64(late/f.Interval), addDuration(now, left), left
}

func (t *task) getTimer(timer *intervalTimer, ptr uint64, unit time.Duration) int64 {
	_, _, left := timer.state(t.Kernel)
	i := timer.Interval
	return t.words(ptr, uint64(i/time.Second), uint64(i%time.Second/unit), uint64(left/time.Second), uint64(left%time.Second/unit))
}

func (t *task) timerfdSettime(f *file, flags, ptr, old uint64) int64 {
	if flags & ^uint64(3) != 0 {
		return -22
	}
	interval, value, err := t.readTimerSpec(ptr, time.Nanosecond)
	if err != 0 {
		return err
	}
	previous := *f.timer
	f.timer.Absolute = flags&1 != 0
	if !f.timer.Absolute && value != 0 {
		value = addDuration(f.timer.now(t.Kernel), value)
	}
	f.timer.Interval, f.timer.Deadline = interval, value
	t.resetEdge(f)
	if old != 0 {
		return t.getTimer(&previous, old, time.Nanosecond)
	}
	return 0
}

// ITIMER_REAL is shared by all threads, including those created before it was armed.
func (t *task) realTimer() *intervalTimer {
	if t.RealTimer == nil {
		t.RealTimer = new(intervalTimer)
		for _, thread := range t.tasks {
			if thread.Group == t.Group {
				thread.RealTimer = t.RealTimer
			}
		}
	}
	return t.RealTimer
}

func (t *task) setitimer(ptr, old uint64) int64 {
	var next intervalTimer
	if ptr != 0 {
		interval, value, err := t.readTimerSpec(ptr, time.Microsecond)
		if err != 0 {
			return err
		}
		if value != 0 {
			next.Interval = interval
			next.Deadline = addDuration(time.Since(t.started), value)
		}
	}
	timer := t.realTimer()
	previous := *timer
	*timer = next
	if old != 0 {
		return t.getTimer(&previous, old, time.Microsecond)
	}
	return 0
}

func (t *task) checkAlarm() {
	ticks, next, _ := t.RealTimer.state(t.Kernel)
	if ticks == 0 {
		return
	}
	t.RealTimer.Deadline = next
	const sigALRM = 14
	const mask = 1 << (sigALRM - 1)
	target := t.tasks[t.Group]
	if target == nil || target.Exited || target.suspended() {
		target = t
	}
	if target.Mask&mask != 0 {
		for _, thread := range t.tasks {
			if thread.Group == t.Group && !thread.Exited && !thread.suspended() && thread.Mask&mask == 0 {
				target = thread
				break
			}
		}
	}
	target.queueSignal(sigALRM, signalInfo{Code: 128}) // SI_KERNEL
}

func (t *task) signalfd(fd, ptr, size, flags uint64) int64 {
	if size != 8 || flags & ^uint64(nonblock|cloexec) != 0 {
		return -22
	}
	var buf [8]byte
	if !t.Read(ptr, buf[:]) {
		return -14
	}
	mask := le.Uint64(buf[:]) &^ (1<<8 | 1<<18) // SIGKILL and SIGSTOP
	if int32(fd) == -1 {
		f := &file{name: "anon_inode:[signalfd]", flags: int(flags) & nonblock, signals: &signalFD{Mask: mask}}
		return t.addfd(f, 0, flags&cloexec != 0)
	}
	f := t.fds[int(fd)]
	if f == nil {
		return -9
	}
	if f.signals == nil {
		return -22
	}
	f.signals.Mask = mask
	t.resetEdge(f)
	return int64(fd)
}

func (t *task) notificationReady(f *file) bool {
	if f.timer != nil {
		return f.timer.Deadline != 0 && f.timer.now(t.Kernel) >= f.timer.Deadline
	}
	return t.Pending&f.signals.Mask != 0
}

// An edge-triggered watch must observe the drain even if the next event
// arrives before the next epoll_wait.
func (t *task) resetEdge(f *file) {
	for _, ep := range t.fds {
		for fd, w := range ep.watches {
			if t.fds[fd] == f && w.Last != 0 {
				w.Last = 0
				ep.watches[fd] = w
			}
		}
	}
}

func (t *task) notificationIO(f *file, addr, size uint64, write bool) int64 {
	if write {
		if f.timer != nil {
			return -22
		}
		return -9
	}
	if f.timer != nil {
		if size < 8 {
			return -22
		}
		ticks, next, _ := f.timer.state(t.Kernel)
		if ticks > 0 {
			if !t.Put64(addr, ticks) {
				return -14
			}
			f.timer.Deadline = next
			t.resetEdge(f)
			return 8
		}
	} else {
		if size < 128 {
			return -22
		}
		var n uint64
		for size-n >= 128 && t.notificationReady(f) {
			sig := bits.TrailingZeros64(t.Pending&f.signals.Mask) + 1
			info := t.dequeueSignal(sig)
			var record [128]byte
			le.PutUint32(record[:], uint32(sig))
			le.PutUint32(record[8:], uint32(info.Code))
			le.PutUint32(record[12:], info.PID)
			le.PutUint32(record[16:], info.UID)
			le.PutUint32(record[40:], info.Status)
			if !t.Write(addr+n, record[:]) {
				if n == 0 {
					return -14
				}
				break
			}
			n += 128
		}
		if n > 0 {
			if !t.notificationReady(f) {
				t.resetEdge(f)
			}
			return int64(n)
		}
	}
	if f.flags&nonblock != 0 {
		return -11
	}
	return t.block()
}
