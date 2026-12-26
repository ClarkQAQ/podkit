package linux

import "time"

type event struct {
	Value     uint64
	Semaphore bool
}

func (t *task) eventIO(f *file, addr, n uint64, write bool) int64 {
	if n < 8 {
		return -22
	}
	ev := f.event
	if write {
		v := t.Uint64(addr)
		if v == ^uint64(0) {
			return -22
		}
		if ev.Value+v >= ev.Value && ev.Value+v != ^uint64(0) {
			ev.Value += v
			return 8
		}
	} else if ev.Value != 0 {
		v := ev.Value
		if ev.Semaphore {
			v = 1
		}
		if !t.Put64(addr, v) {
			return -14
		}
		ev.Value -= v
		return 8
	}
	if f.flags&2048 != 0 {
		return -11
	}
	return t.block()
}

type watch struct {
	Events, Last uint32
	Data         uint64
}

func (t *task) epoll(num uint64, ep *file, b, c, d, e uint64) int64 {
	if ep == nil {
		return -9
	}
	if ep.watches == nil {
		return -22
	}
	if num == 21 {
		fd := int(c)
		if t.fds[fd] == nil {
			return -9
		}
		if t.fds[fd] == ep {
			return -22
		}
		if f := t.fds[fd]; f.node != nil && f.dev == nil && !f.tty {
			return -1
		}
		_, exists := ep.watches[fd]
		switch b {
		case 1:
			if exists {
				return -17
			}
		case 2:
			if !exists {
				return -2
			}
			delete(ep.watches, fd)
			return 0
		case 3:
			if !exists {
				return -2
			}
		default:
			return -22
		}
		var ev [16]byte
		if !t.Read(d, ev[:]) {
			return -14
		}
		ep.watches[fd] = watch{Events: le.Uint32(ev[:]), Data: le.Uint64(ev[8:])}
		return 0
	}
	if int32(c) <= 0 {
		return -22
	}
	var n int64
	for fd, w := range ep.watches {
		if t.fds[fd] == nil {
			delete(ep.watches, fd)
			continue
		}
		active := uint32(t.ready(fd, uint16(w.Events)))
		ready := active
		if w.Events&(1<<31) != 0 {
			ready &^= w.Last
		}
		w.Last = active
		ep.watches[fd] = w
		if ready == 0 {
			continue
		}
		if t.words(b+uint64(n)*16, uint64(ready), w.Data) != 0 {
			return -14
		}
		if w.Events&(1<<30) != 0 {
			w.Events = 0
			ep.watches[fd] = w
		}
		n++
		if uint64(n) == c {
			break
		}
	}
	if n > 0 {
		t.Until = time.Time{}
		return n
	}
	if num == 441 {
		if d != 0 && t.timeout(t.duration(d)) {
			return 0
		}
	} else if int32(d) >= 0 && t.timeout(time.Duration(int32(d))*time.Millisecond) {
		return 0
	}
	return t.block()
}
func (t *task) futex(a, b, c, d, mask uint64) int64 {
	op := b & 127
	switch op {
	case 0, 9:
		if t.Woken {
			t.Woken = false
			t.Futex = 0
			t.Until = time.Time{}
			return 0
		}
		if t.Futex == 0 {
			var buf [4]byte
			if !t.Read(a, buf[:]) {
				return -14
			}
			if le.Uint32(buf[:]) != uint32(c) {
				return -11
			}
			if op == 0 {
				mask = 0xffffffff
			}
			if mask == 0 {
				return -22
			}
			t.Futex = a
			t.FutexMask = uint32(mask)
		}
		if d != 0 {
			delay := t.duration(d)
			if op == 9 {
				if b&256 != 0 {
					delay -= time.Duration(time.Now().UnixNano())
				} else {
					delay -= time.Since(t.started)
				}
			}
			if t.timeout(delay) {
				t.Futex = 0
				return -110
			}
		}
		return t.block()
	case 1, 10:
		if op == 1 {
			mask = 0xffffffff
		}
		if mask == 0 {
			return -22
		}
		var n uint64
		for _, other := range t.tasks {
			if n >= c {
				break
			}
			if other.Space == t.Space && other.Futex == a && !other.Woken && other.FutexMask&uint32(mask) != 0 {
				other.Woken = true
				n++
			}
		}
		return int64(n)
	}
	return -38
}
