package linux

import "time"

type event struct {
	Value     uint64
	Semaphore bool
}

func (e *event) ready() uint16 {
	var active uint16
	if e.Value > 0 {
		active |= 1
	}
	if e.Value < ^uint64(1) {
		active |= 4
	}
	return active
}

// Registration, notification and the readiness check all hold the kernel
// lock. One change wakes every thread sharing the open description.
func (t *task) waitFile(f *file, deadline time.Time) int64 {
	if f.change == nil {
		f.change = make(chan struct{})
	}
	t.streamChange = f.change
	return t.blockOnEventUntil(deadline)
}

func (f *file) changed() {
	if f.change != nil {
		close(f.change)
		f.change = nil
	}
}

// An eventfd write wakes EPOLLIN waiters even if the previous notification
// has not been drained. Edge-triggered consumers may rely on this wakeup.
func (f *file) signalEvent(value uint64) {
	f.event.Value += value
	f.eventChanged(1)
}

func (f *file) eventChanged(mask uint32) {
	f.changed()
	for key, w := range f.watchers {
		w.Last &^= mask
		key.f.trackWatch(watchKey{key.fd, f}, w)
	}
}

func (t *task) eventIO(f *file, addr, n uint64, write bool) int64 {
	if n < 8 || write && n != 8 {
		return -22
	}
	ev := f.event
	if write {
		var data [8]byte
		if !t.Read(addr, data[:]) {
			return -14
		}
		v := le.Uint64(data[:])
		if v == ^uint64(0) {
			return -22
		}
		if ev.Value+v >= ev.Value && ev.Value+v != ^uint64(0) {
			f.signalEvent(v)
			return 8
		}
	} else if ev.Value != 0 {
		v := ev.Value
		if ev.Semaphore {
			v = 1
		}
		ev.Value -= v
		f.eventChanged(4)
		if !t.Put64(addr, v) {
			return -14
		}
		return 8
	}
	if f.flags&2048 != 0 {
		return -11
	}
	return t.waitFile(f, time.Time{})
}

// Linux keys registrations by both the fd number and the open file description.
type watchKey struct {
	fd int
	f  *file
}

type watch struct {
	Events, Last uint32
	Data         uint64
	Disabled     bool
}

func (ep *file) setWatch(fd int, f *file, w *watch) {
	if f.watchers == nil {
		f.watchers = make(map[watchKey]*watch)
	}
	ep.watches[watchKey{fd, f}] = w
	f.watchers[watchKey{fd, ep}] = w
	ep.trackWatch(watchKey{fd, f}, w)
}

// Event counters have explicit transitions. Only keep ready counters and
// descriptors that require a readiness probe in the epoll scan.
func (ep *file) trackWatch(key watchKey, w *watch) {
	if w.Disabled || key.f.event != nil && uint32(key.f.event.ready())&w.Events&^w.Last == 0 {
		delete(ep.candidates, key)
		return
	}
	if ep.candidates == nil {
		ep.candidates = make(map[watchKey]*watch)
	}
	ep.candidates[key] = w
	ep.changed()
}

func (ep *file) removeWatch(key watchKey) {
	delete(ep.watches, key)
	delete(ep.candidates, key)
	delete(key.f.watchers, watchKey{key.fd, ep})
	ep.changed()
}

func (f *file) detachWatches() {
	f.changed()
	for key := range f.watchers {
		key.f.removeWatch(watchKey{key.fd, f})
	}
	for key := range f.watches {
		delete(key.f.watchers, watchKey{key.fd, f})
	}
	f.watchers, f.watches, f.candidates = nil, nil, nil
}

func (ep *file) watchLoop(f *file, depth int) bool {
	if f.watches == nil {
		return false
	}
	if f == ep || depth > 4 {
		return true
	}
	for key := range f.watches {
		if ep.watchLoop(key.f, depth+1) {
			return true
		}
	}
	return false
}

// Sample the deassertion before another producer can refill a drained fd.
func (t *task) updateEdges(f *file) {
	for key, w := range f.watchers {
		if w.Last != 0 {
			w.Last &= uint32(t.readyFile(f, uint16(w.Last)))
		}
		if len(key.f.watchers) > 0 {
			t.updateEdges(key.f)
		}
	}
}

func (t *task) epollReady(ep *file) bool {
	for key, w := range ep.candidates {
		if uint32(t.readyFile(key.f, uint16(w.Events)))&^w.Last != 0 {
			return true
		}
	}
	return false
}

func (t *task) epoll(num uint64, ep *file, b, c, d, e uint64) int64 {
	if ep == nil {
		return -9
	}
	if ep.watches == nil {
		return -22
	}
	size := uint64(16)
	if t.isX86() {
		size = 12
	}
	if num == 21 {
		fd := int(c)
		f := t.fds[fd]
		if f == nil {
			return -9
		}
		if f == ep {
			return -22
		}
		if f.node != nil && f.dev == nil && f.ring == nil && !f.tty && f.input == nil && f.output == nil {
			return -1
		}
		key := watchKey{fd, f}
		_, exists := ep.watches[key]
		switch b {
		case 1:
			if exists {
				return -17
			}
			if ep.watchLoop(f, 1) {
				return -40
			}
		case 2:
			if !exists {
				return -2
			}
			ep.removeWatch(key)
			t.updateEdges(ep)
			return 0
		case 3:
			if !exists {
				return -2
			}
		default:
			return -22
		}
		var ev [16]byte
		if !t.Read(d, ev[:size]) {
			return -14
		}
		ep.setWatch(fd, f, &watch{Events: le.Uint32(ev[:]), Data: le.Uint64(ev[size-8:])})
		t.updateEdges(ep)
		return 0
	}
	if int32(c) <= 0 {
		return -22
	}
	wait := time.Duration(int32(d)) * time.Millisecond
	if num == 441 {
		wait = -1
		if d != 0 {
			var err int64
			if wait, err = t.readTimespec(d); err != 0 {
				return err
			}
		}
	}
	var n int64
	for key, w := range ep.candidates {
		active := uint32(t.readyFile(key.f, uint16(w.Events)))
		w.Last &= active
		if active == w.Last {
			continue
		}
		var ev [16]byte
		le.PutUint32(ev[:], active)
		le.PutUint64(ev[size-8:], w.Data)
		if !t.Write(b+uint64(n)*size, ev[:size]) {
			return -14
		}
		if w.Events&(1<<31) != 0 {
			w.Last = active
		}
		w.Disabled = w.Events&(1<<30) != 0
		if w.Disabled || key.f.event != nil && w.Last != 0 {
			delete(ep.candidates, key)
		}
		n++
		if uint64(n) == c {
			break
		}
	}
	if n > 0 {
		t.updateEdges(ep)
		t.Until = time.Time{}
		return n
	}
	if wait >= 0 && t.timeout(wait) {
		return 0
	}
	var deadline time.Time
	for key, w := range ep.candidates {
		if timer := key.f.timer; timer != nil {
			// An undrained edge must not keep waking on a past deadline.
			if w.Events&1 != 0 && w.Last&1 == 0 {
				deadline = earlier(deadline, timer.wakeAt(t.Kernel))
			}
			continue
		}
		if t.wake == nil || key.f.sock == nil || key.f.sock.queue == nil {
			return t.block()
		}
	}
	for key, w := range ep.candidates {
		if s := key.f.sock; s != nil {
			t.subscribeSocket(s, uint16(w.Events), uint16(w.Last))
		}
	}
	return t.waitFile(ep, deadline)
}
