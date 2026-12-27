package linux

import "time"

func (t *task) readTimespec(ptr uint64) (time.Duration, int64) {
	var data [16]byte
	if !t.Read(ptr, data[:]) {
		return 0, -14
	}
	value, ok := timerDuration(data[:], time.Nanosecond)
	if !ok {
		return 0, -22
	}
	return value, 0
}

func (t *task) clockTime(num, clock, ptr uint64) int64 {
	if num == 169 {
		if clock != 0 {
			ns := t.realtime()
			if err := t.words(clock, uint64(ns/1e9), uint64(ns%1e9/1000)); err != 0 {
				return err
			}
		}
		if ptr != 0 && !t.Put64(ptr, t.adjust.Timezone) {
			return -14
		}
		return 0
	}
	var now time.Duration
	switch id := int32(clock); id {
	case 0, 5, 8, 11:
		now = t.wallClock(id)
	case 1, 4, 6, 7, 9:
		now = time.Since(t.started)
	case 2:
		now = t.processCPU()
	case 3:
		now = t.CPUTime
	default:
		// Linux encodes process and thread CPU clock IDs in negative clockids.
		if id >= 0 || id&3 == 3 {
			return -22
		}
		target := t
		if pid := ^(id >> 3); pid != 0 {
			target = t.tasks[int(pid)]
		}
		if target == nil {
			return -22
		}
		if id&4 != 0 {
			now = target.CPUTime
		} else {
			now = target.processCPU()
		}
	}
	if num == 114 {
		if ptr == 0 {
			return 0
		}
		now = 1
	}
	return t.words(ptr, uint64(now/time.Second), uint64(now%time.Second))
}

// A restarted relative sleep retains its absolute expiry in the kernel
// restart block. A subsequent explicit restart sees that expired deadline.
const expiredSleep = ^uint64(0)

func (t *task) restartSyscall(args [6]uint64) int64 {
	switch t.Restart {
	case expiredSleep:
		return 0
	case 101, 115:
		if !t.Until.IsZero() && !t.timeout(0) {
			return t.blockOnEvent()
		}
		t.Restart = expiredSleep
		return 0
	case 98:
		ret := t.futex(98, args)
		if !t.waiting {
			t.Restart = 0
		}
		return ret
	}
	return -4
}

func (t *task) nanosleep(clock int32, flags, ptr uint64) int64 {
	t.Restart = 0
	switch clock {
	case 0, 1, 2, 3, 7, 8, 9, 11:
	case 4, 5, 6:
		return -95
	default:
		return -22
	}
	delay, err := t.readTimespec(ptr)
	if err != 0 {
		return err
	}
	absolute := flags&1 != 0
	switch clock {
	case 0, 8, 11:
		if absolute {
			if t.wallClock(clock) >= delay {
				return 0
			}
			return t.block()
		}
	case 1, 7, 9:
		if absolute {
			delay -= time.Since(t.started)
		}
	case 2:
		now := t.processCPU()
		if !absolute {
			if t.SleepCPU == 0 {
				t.SleepCPU = addDuration(now, delay)
			}
			delay = t.SleepCPU
		}
		if now < delay {
			return t.block()
		}
		t.SleepCPU = 0
		return 0
	case 3:
		return -22
	}
	if t.timeout(delay) {
		return 0
	}
	return t.blockOnEvent()
}
