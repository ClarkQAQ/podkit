package media

import (
	"syscall"
	"time"

	"github.com/ClarkQAQ/podkit/device"
)

func (s *stream) alsa(m device.Memory, req, arg uint64) (int64, error) {
	d := s.d
	b := make([]byte, req>>16&0x3fff)
	if req>>30&1 != 0 && len(b) > 0 && !m.Read(arg, b) {
		return 0, syscall.EFAULT
	}
	switch req {
	case 0x80044100, 0x80045500: // PVERSION
		le.PutUint32(b, 0x2000f)
	case 0x81785501: // CARD_INFO
		copy(b[8:], "Host")
		copy(b[24:], "podkit")
		copy(b[40:], "Host PCM")
		copy(b[72:], "podkit host audio")
	case 0xc0045530: // PCM_NEXT_DEVICE
		if int32(le.Uint32(b)) < 0 {
			clear(b)
		} else {
			le.PutUint32(b, ^uint32(0))
		}
	case 0x81204101, 0xc1205531: // PCM_INFO
		kind := s.kind
		if kind == control {
			kind = int(le.Uint32(b[8:]))
			if le.Uint32(b) != 0 || kind > 1 || kind == 0 && !d.cfg.Playback || kind == 1 && !d.cfg.Microphone {
				return 0, syscall.ENOENT
			}
		}
		clear(b)
		le.PutUint32(b[8:], uint32(kind))
		copy(b[16:], "Host")
		copy(b[80:], "Host PCM")
		le.PutUint32(b[200:], 1)
		le.PutUint32(b[204:], 1)
	default:
		if s.kind == control {
			return 0, syscall.ENOTTY
		}
		switch req {
		case 0xc2604110, 0xc2604111: // HW_REFINE / HW_PARAMS
			if err := s.params(b, req == 0xc2604111); err != nil {
				return 0, err
			}
		case 0x4112: // HW_FREE
			d.configure(s.kind, soundFormat{})
			s.state, s.frames = 0, 0
		case 0xc0884113: // SW_PARAMS
			if le.Uint64(b[64:]) == 0 {
				le.PutUint64(b[64:], uint64(s.buffer)<<32)
			}
		case 0x4140, 0x4141: // PREPARE / RESET
			s.state, s.frames = 2, 0
		case 0x4142, 0x4147: // START / RESUME
			s.state = 3
			d.startSound(s.kind)
		case 0x4143, 0x4144: // DROP / DRAIN
			s.state = 1
			d.stopSound(s.kind, req == 0x4144)
		case 0x80984120, 0xc0984124, 0x80084121, 0xc0884123: // STATUS / STATUS_EXT / DELAY / SYNC_PTR
			var queued uint64
			if st := d.sound[s.kind]; st != nil {
				queued = uint64(st.queued())
			}
			avail, hw := queued, s.frames+queued
			if s.kind == playback {
				avail = uint64(s.buffer) - min(queued, uint64(s.buffer))
				hw = s.frames - min(s.frames, queued)
			}
			switch req {
			case 0x80084121:
				le.PutUint64(b, queued)
			case 0xc0884123:
				le.PutUint32(b[8:], s.state)
				le.PutUint64(b[16:], hw)
				le.PutUint64(b[72:], s.frames)
			default:
				now := time.Now()
				le.PutUint32(b, s.state)
				le.PutUint64(b[24:], uint64(now.Unix()))
				le.PutUint64(b[32:], uint64(now.Nanosecond()))
				le.PutUint64(b[40:], s.frames)
				le.PutUint64(b[48:], hw)
				le.PutUint64(b[56:], queued)
				le.PutUint64(b[64:], avail)
			}
		case 0x40184150, 0x80184151: // WRITEI_FRAMES / READI_FRAMES
			if req == 0x80184151 && !m.Read(arg, b) {
				return 0, syscall.EFAULT
			}
			return 0, s.transfer(m, b, arg, req == 0x40184150)
		default:
			return 0, syscall.ENOTTY
		}
	}
	if req>>30&2 != 0 && !m.Write(arg, b) {
		return 0, syscall.EFAULT
	}
	return 0, nil
}

// Linux exposes access, format and subformat as 256-bit masks, followed by
// twelve snd_interval values. Negotiation intersects the caller's constraints.
func (s *stream) params(b []byte, apply bool) error {
	var changed uint32
	for i, supported := range []uint32{1 << 3, 1<<1 | 1<<2, 1} {
		mask := b[4+32*i : 4+32*(i+1)]
		old := le.Uint32(mask)
		value := old & supported
		if value == 0 {
			return syscall.EINVAL
		}
		if apply && i == 1 && value&4 != 0 {
			value = 4
		}
		if old != value {
			changed |= 1 << i
		}
		clear(mask)
		le.PutUint32(mask, value)
	}
	type bounds struct{ low, high uint32 }
	ranges := [12]bounds{
		{8, 16}, {8, 32}, {1, 2}, {8000, 48000},
		{1, 2048000}, {16, 16384}, {16, 65536}, {2, 64},
		{1, 8192000}, {32, 65536}, {32, 262144}, {0, 0},
	}
	switch le.Uint32(b[36:]) {
	case 2:
		ranges[0] = bounds{8, 8}
	case 4:
		ranges[0] = bounds{16, 16}
	}
	for i, p := range ranges {
		iv := b[260+i*12:]
		low, high, flags := le.Uint32(iv), le.Uint32(iv[4:]), le.Uint32(iv[8:])
		if flags&8 != 0 || flags&1 != 0 && low == ^uint32(0) || flags&2 != 0 && high == 0 {
			return syscall.EINVAL
		}
		p.low = max(p.low, low+(flags&1))
		p.high = min(p.high, high-(flags>>1&1))
		if p.low > p.high {
			return syscall.EINVAL
		}
		ranges[i] = p
	}
	// Channel and sample width determine the frame and byte counts.
	w := bounds{ranges[0].low * ranges[2].low, ranges[0].high * ranges[2].high}
	ranges[1] = bounds{max(ranges[1].low, w.low), min(ranges[1].high, w.high)}
	for _, i := range []int{5, 9} {
		ranges[i+1].low = max(ranges[i+1].low, ranges[i].low*ranges[1].low/8)
		ranges[i+1].high = min(ranges[i+1].high, ranges[i].high*ranges[1].high/8)
	}
	for i, p := range ranges {
		iv := b[260+i*12:]
		if p.low > p.high {
			return syscall.EINVAL
		}
		if le.Uint32(iv) != p.low || le.Uint32(iv[4:]) != p.high {
			changed |= 1 << (i + 8)
		}
		le.PutUint32(iv, p.low)
		le.PutUint32(iv[4:], p.high)
		le.PutUint32(iv[8:], 4)
	}
	le.PutUint32(b[512:], 0)
	le.PutUint32(b[516:], changed)
	le.PutUint32(b[520:], 0x100) // interleaved
	le.PutUint32(b[524:], ranges[0].low)
	if ranges[3].low == ranges[3].high {
		le.PutUint32(b[528:], ranges[3].low)
		le.PutUint32(b[532:], 1)
	}
	if apply {
		rate := ranges[3].high
		s.buffer = ranges[9].high
		s.d.configure(s.kind, soundFormat{int(rate), int(ranges[2].high), int(ranges[0].high / 8)})
		s.state, s.frames = 1, 0
	}
	return nil
}

func (s *stream) transfer(m device.Memory, b []byte, arg uint64, write bool) error {
	d := s.d
	if write != (s.kind == playback) {
		return syscall.EBADF
	}
	d.startSound(s.kind)
	st := d.sound[s.kind]
	if st == nil {
		return syscall.EINVAL
	}
	addr, frames := le.Uint64(b[8:]), le.Uint64(b[16:])
	if st.failed.Load() {
		return syscall.EIO
	}
	frame := uint64(st.bytes * st.channels)
	limit := uint64(max(1, s.buffer))
	if write {
		queued := uint64(st.queued())
		limit = min(limit, uint64(len(st.buf)/st.channels))
		limit -= min(queued, limit)
	}
	data := make([]byte, min(frames, limit)*frame)
	n := len(data)
	if write {
		if !m.Read(addr, data) {
			return syscall.EFAULT
		}
		st.write(data)
	} else {
		n = st.read(data)
		if n > 0 && !m.Write(addr, data[:n]) {
			return syscall.EFAULT
		}
	}
	if n == 0 && frames > 0 {
		return syscall.EAGAIN
	}
	done := uint64(n) / frame
	s.frames += done
	s.state = 3
	le.PutUint64(b, done)
	if !m.Write(arg, b[:8]) {
		return syscall.EFAULT
	}
	return nil
}
