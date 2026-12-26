package linux

import (
	"math"
	"time"
)

type clockAdjustment struct {
	Timezone                     uint64
	Start, Offset                time.Duration
	Frequency, Tick              int64
	MaxError, EstError, Constant int64
	Status, TAI                  uint32
}

// Frequency is scaled by 2^16 ppm. Slew outstanding offsets at 500 ppm.
func (a clockAdjustment) correction(now time.Duration) (int64, time.Duration) {
	elapsed := max(now-a.Start, 0)
	step := min(max(a.Offset, -elapsed/2000), elapsed/2000)
	drift := float64(a.Frequency) / (65536 * 1e6)
	if a.Tick != 0 {
		drift += float64(a.Tick-10000) / 10000
	}
	return int64(step) + int64(float64(elapsed)*drift), a.Offset - step
}

func (k *Kernel) realtime() int64 {
	return k.adjust.realtime(k.started, k.wallOffset)
}

func (a clockAdjustment) realtime(started time.Time, offset int64) int64 {
	now := time.Now()
	drift, _ := a.correction(now.Sub(started))
	return now.UnixNano() + offset + drift
}

func (k *Kernel) syncQuotaClock() {
	adjust, started, offset := k.adjust, k.started, k.wallOffset
	k.FS.SetQuotaClock(func() int64 {
		return adjust.realtime(started, offset) / int64(time.Second)
	})
}

func (k *Kernel) wallClock(id int32) time.Duration {
	now := time.Duration(k.realtime())
	if id == 11 {
		now += time.Duration(k.adjust.TAI) * time.Second
	}
	return now
}

func (t *task) adjtimex(ptr uint64) int64 {
	var buf [208]byte
	if !t.Read(ptr, buf[:]) {
		return -14
	}
	mode := le.Uint32(buf[:])
	if mode != 0 && mode != 0xa001 && !t.hasCapability(capSysTime) {
		return -1
	}
	now := time.Since(t.started)
	a := t.adjust
	if a.Tick == 0 {
		a.Tick = 10000
	}
	drift, left := a.correction(now)
	a.Offset, a.Start = left, now
	read := func(offset int) int64 { return int64(le.Uint64(buf[offset:])) }
	unit := time.Microsecond
	var jump int64
	switch mode {
	case 0x8001, 0xa001: // ADJ_OFFSET_SINGLESHOT or ADJ_OFFSET_SS_READ
		if mode == 0x8001 {
			if read(8) > math.MaxInt64/int64(unit) || read(8) < math.MinInt64/int64(unit) {
				return -22
			}
			a.Offset = time.Duration(read(8)) * time.Microsecond
		}
	default:
		if mode&^uint32(0x71bf) != 0 {
			return -22
		}
		if mode&0x10 != 0 {
			a.Status = a.Status&^0xff | le.Uint32(buf[40:])&0xff
		}
		if mode&0x1000 != 0 {
			a.Status &^= 0x2000
		}
		if mode&0x2000 != 0 {
			a.Status |= 0x2000
		}
		if a.Status&0x2000 != 0 {
			unit = time.Nanosecond
		}
		if mode&1 != 0 {
			limit := int64(500 * time.Millisecond / unit)
			a.Offset = time.Duration(max(-limit, min(read(8), limit))) * unit
			left = a.Offset
		}
		if mode&2 != 0 {
			a.Frequency = max(-500<<16, min(500<<16, read(16)))
		}
		if mode&4 != 0 {
			a.MaxError = read(24)
		}
		if mode&8 != 0 {
			a.EstError = read(32)
		}
		if mode&0x20 != 0 {
			a.Constant = min(10, max(0, read(48)))
		}
		if mode&0x80 != 0 && read(48) > 0 {
			a.TAI = uint32(read(48))
		}
		if mode&0x100 != 0 {
			seconds, fraction := read(72), read(80)
			if fraction < 0 || fraction >= int64(time.Second/unit) ||
				seconds < math.MinInt64/int64(time.Second) || seconds > math.MaxInt64/int64(time.Second) {
				return -22
			}
			jump = seconds*int64(time.Second) + fraction*int64(unit)
			if t.realtime()+jump < int64(now) {
				return -22
			}
		}
		if mode&0x4000 != 0 {
			if read(88) < 9000 || read(88) > 11000 {
				return -22
			}
			a.Tick = read(88)
		}
	}
	if mode != 0 && mode != 0xa001 {
		t.wallOffset += drift + jump
		t.adjust = a
		t.syncQuotaClock()
	}
	clear(buf[4:])
	write := func(offset int, v int64) { le.PutUint64(buf[offset:], uint64(v)) }
	write(8, int64(left/unit))
	write(16, a.Frequency)
	write(24, a.MaxError)
	write(32, a.EstError)
	le.PutUint32(buf[40:], a.Status)
	write(48, a.Constant)
	write(56, 1)
	write(64, 500<<16)
	ns := t.realtime()
	write(72, ns/1e9)
	write(80, ns%1e9/int64(unit))
	write(88, a.Tick)
	le.PutUint32(buf[160:], a.TAI)
	if !t.Write(ptr, buf[:]) {
		return -14
	}
	if a.Status&0x40 != 0 {
		return 5
	}
	return 0
}
