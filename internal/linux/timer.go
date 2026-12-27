package linux

import (
	"math"
	"math/bits"
	"time"
)

type intervalTimer struct {
	Clock              int32
	Owner              int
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
	if f.Clock == 2 || f.Clock == 3 {
		owner := k.tasks[f.Owner]
		if owner == nil {
			return 0
		}
		if f.Clock == 3 {
			return owner.CPUTime
		}
		return owner.processCPU()
	}
	if f.Absolute && (f.Clock == 0 || f.Clock == 8 || f.Clock == 11) {
		return k.wallClock(f.Clock)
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
	f.eventChanged(1)
	t.updateEdges(f)
	if old != 0 {
		return t.getTimer(&previous, old, time.Nanosecond)
	}
	return 0
}

type processTimers struct {
	Interval [3]intervalTimer
	POSIX    map[int32]*posixTimer
	Next     int32
}

func (t *task) processTimers() *processTimers {
	if t.Timers == nil {
		t.Timers = new(processTimers)
		for _, thread := range t.tasks {
			if thread.Group == t.Group {
				thread.Timers = t.Timers
			}
		}
	}
	return t.Timers
}

// Changing a process timer can shorten a sibling's existing wait.
func (t *task) timerChanged() {
	for _, thread := range t.tasks {
		if thread != t && thread.Group == t.Group && thread.waiting {
			notifyReady(thread.wake)
		}
	}
}

func (timer *intervalTimer) wakeAt(k *Kernel) time.Time {
	if timer.Deadline == 0 {
		return time.Time{}
	}
	// CPU clocks and adjustable wall clocks do not track uptime.
	if timer.Clock == 2 || timer.Clock == 3 || timer.Absolute && (timer.Clock == 0 || timer.Clock == 8 || timer.Clock == 11) {
		return time.Now().Add(time.Millisecond)
	}
	return k.started.Add(timer.Deadline)
}

func (t *task) timerDeadline() time.Time {
	var next time.Time
	for i := range t.Timers.Interval {
		next = earlier(next, t.Timers.Interval[i].wakeAt(t.Kernel))
	}
	for _, p := range t.Timers.POSIX {
		if p.Signal != 0 {
			next = earlier(next, p.Timer.wakeAt(t.Kernel))
		}
	}
	return next
}

func (t *task) setitimer(timer *intervalTimer, which uint32, ptr, old uint64) int64 {
	var next intervalTimer
	if ptr != 0 {
		interval, value, err := t.readTimerSpec(ptr, time.Microsecond)
		if err != 0 {
			return err
		}
		if value != 0 {
			if which != 0 {
				next.Clock, next.Owner = 2, t.Group
			}
			next.Interval = interval
			next.Deadline = addDuration(next.now(t.Kernel), value)
		}
	}
	previous := *timer
	*timer = next
	t.timerChanged()
	if old != 0 {
		return t.getTimer(&previous, old, time.Microsecond)
	}
	return 0
}

type posixTimer struct {
	Timer          intervalTimer
	Signal, Thread int
	Value          uint64
	Overrun        int32
}

func (t *task) createTimer(clock int32, event, idptr uint64) int64 {
	switch clock {
	case 0, 1, 2, 3, 7, 8, 9, 11:
	default:
		return -22
	}
	timers := t.processTimers()
	id := timers.Next
	for timers.POSIX[id] != nil {
		id = (id + 1) & math.MaxInt32
	}
	p := &posixTimer{Signal: 14, Value: uint64(id)}
	p.Timer.Clock = clock
	if clock == 3 {
		p.Timer.Owner = t.ID
	} else if clock == 2 {
		p.Timer.Owner = t.Group
	}
	if event != 0 {
		var data [64]byte
		if !t.Read(event, data[:]) {
			return -14
		}
		p.Value = le.Uint64(data[:])
		p.Signal = int(le.Uint32(data[8:]))
		switch le.Uint32(data[12:]) {
		case 1: // SIGEV_NONE
			p.Signal = 0
		case 4: // SIGEV_THREAD_ID
			p.Thread = int(le.Uint32(data[16:]))
			thread := t.tasks[p.Thread]
			if thread == nil || thread.Group != t.Group || thread.Exited {
				return -22
			}
			fallthrough
		case 0: // SIGEV_SIGNAL
			if p.Signal == 0 || p.Signal > 64 {
				return -22
			}
		default:
			return -22
		}
	}
	if !t.Put32(idptr, uint32(id)) {
		return -14
	}
	if timers.POSIX == nil {
		timers.POSIX = make(map[int32]*posixTimer)
	}
	timers.POSIX[id] = p
	timers.Next = (id + 1) & math.MaxInt32
	return 0
}

func (t *task) posixTimer(num uint64, id int32, a, b, c uint64) int64 {
	if num == 107 {
		return t.createTimer(id, a, b)
	}
	var interval, value time.Duration
	if num == 110 {
		// Linux copies and validates the new setting before looking up the ID.
		if b == 0 {
			return -22
		}
		var err int64
		interval, value, err = t.readTimerSpec(b, time.Nanosecond)
		if err != 0 {
			return err
		}
		if value == 0 {
			interval = 0
		}
	}
	if t.Timers == nil || t.Timers.POSIX[id] == nil {
		return -22
	}
	p := t.Timers.POSIX[id]
	switch num {
	case 108:
		return t.getTimer(&p.Timer, a, time.Nanosecond)
	case 109:
		return int64(p.Overrun)
	case 110:
		previous := p.Timer
		// common_timer_get observes the hrtimer expiry even after a
		// SIGEV_NONE timer is disarmed. Only its interval is cleared.
		if value != 0 || p.Signal != 0 || p.Timer.Clock == 2 || p.Timer.Clock == 3 {
			p.Timer.Absolute = a&1 != 0
			if !p.Timer.Absolute && value != 0 {
				value = addDuration(p.Timer.now(t.Kernel), value)
			}
			p.Timer.Deadline = value
		}
		p.Timer.Interval = interval
		p.Overrun = 0
		t.timerChanged()
		if c != 0 {
			return t.getTimer(&previous, c, time.Nanosecond)
		}
	case 111:
		delete(t.Timers.POSIX, id)
		t.timerChanged()
	}
	return 0
}

func (t *task) checkTimers() {
	for which, sig := range [...]int{14, 26, 27} {
		timer := &t.Timers.Interval[which]
		if ticks, next, _ := timer.state(t.Kernel); ticks != 0 {
			timer.Deadline = next
			t.signalTarget(sig).queueSignal(sig, signalInfo{Code: 128})
		}
	}
	for id, p := range t.Timers.POSIX {
		ticks, next, _ := p.Timer.state(t.Kernel)
		if ticks == 0 {
			continue
		}
		p.Timer.Deadline = next
		if p.Signal == 0 {
			continue
		}
		target := t.signalTarget(p.Signal)
		if p.Thread != 0 {
			target = t.tasks[p.Thread]
			if target == nil || target.Exited {
				continue
			}
		}
		target.queueTimer(id, p, ticks)
	}
}

// At most one signal per POSIX timer can be pending, including real-time signals.
func (t *task) queueTimer(id int32, p *posixTimer, ticks uint64) {
	q := t.SignalQueue[p.Signal]
	for i := range q {
		if q[i].Code == -2 && q[i].TimerID == id {
			q[i].Overrun = int32(min(uint64(q[i].Overrun)+ticks, math.MaxInt32))
			return
		}
	}
	t.queueSignal(p.Signal, signalInfo{Code: -2, TimerID: id, Value: p.Value, Overrun: int32(min(ticks-1, math.MaxInt32))})
}

func (t *task) signalfd(fd, ptr, size, flags uint64) int64 {
	if size != 8 || flags & ^uint64(nonblock|cloexec) != 0 {
		return -22
	}
	var buf [8]byte
	if !t.Read(ptr, buf[:]) {
		return -14
	}
	mask := le.Uint64(buf[:]) &^ unmaskable
	if int32(fd) == -1 {
		f := &file{name: "anon_inode:[signalfd]", flags: int(flags)&nonblock | 2, signals: &signalFD{Mask: mask}}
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
	for _, w := range f.watchers {
		w.Last = 0
	}
}

func (t *task) notificationIO(f *file, addr, size uint64, write bool) int64 {
	if write {
		return -22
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
			f.eventChanged(1)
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
			le.PutUint32(record[4:], uint32(info.Errno))
			le.PutUint32(record[8:], uint32(info.Code))
			le.PutUint32(record[12:], info.PID)
			le.PutUint32(record[16:], info.UID)
			le.PutUint32(record[24:], uint32(info.TimerID))
			le.PutUint32(record[32:], uint32(info.Overrun))
			le.PutUint32(record[40:], info.Status)
			le.PutUint32(record[44:], uint32(info.Value))
			le.PutUint64(record[48:], info.Value)
			le.PutUint64(record[56:], info.Utime)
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
	if f.timer != nil {
		return t.waitFile(f, f.timer.wakeAt(t.Kernel))
	}
	return t.block()
}
