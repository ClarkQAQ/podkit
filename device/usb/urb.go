package usb

import (
	"context"
	"errors"
	"syscall"

	"github.com/ClarkQAQ/podkit/device"
)

type urb struct {
	Transfer
	addr, buf uint64
	cancel    context.CancelFunc
	status    int32
	n         int
}

func (h *handle) submit(m device.Memory, addr uint64) error {
	var b [56]byte
	if !m.Read(addr, b[:]) {
		return syscall.EFAULT
	}
	if b[0] > 3 {
		return syscall.EINVAL
	}
	r := &urb{addr: addr, buf: le.Uint64(b[16:])}
	r.Type = [4]byte{1, 3, 0, 2}[b[0]]
	r.Endpoint = b[1]
	flags := le.Uint32(b[8:])
	if flags&0x40 != 0 {
		r.Flags |= 1
	}
	if flags&1 != 0 {
		r.Flags |= 2
	}
	size := int(le.Uint32(b[24:]))
	switch r.Type {
	case 0:
		if size < 8 {
			return syscall.EINVAL
		}
		if !m.Read(r.buf, r.Setup[:]) {
			return syscall.EFAULT
		}
		r.buf += 8
		size -= 8
	case 1:
		count := le.Uint32(b[36:])
		off := 0
		for i := range count {
			if !m.Read(addr+56+12*uint64(i), b[:4]) {
				return syscall.EFAULT
			}
			n := int(le.Uint32(b[:]))
			if n > size-off {
				return syscall.EINVAL
			}
			r.Packets = append(r.Packets, Packet{Offset: off, Length: n})
			off += n
		}
	}
	if err := loadData(m, &r.Transfer, r.buf, size); err != nil {
		return err
	}
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	if h.requests == nil || h.p.ctx.Err() != nil {
		return syscall.ENODEV
	}
	if h.requests[addr] != nil {
		return syscall.EBUSY
	}
	ctx, cancel := context.WithCancel(h.p.ctx)
	r.cancel = cancel
	h.requests[addr] = r
	h.c.pending++
	key := r.Endpoint
	if r.Type == 0 {
		key = 0
	}
	head, tail := h.p.tail[key], make(chan struct{})
	h.p.tail[key] = tail
	h.beginTransfer()
	go func() {
		defer h.endTransfer()
		defer close(tail)
		if head != nil {
			select {
			case <-head:
			case <-ctx.Done():
			}
		}
		var n int
		var err error
		if ctx.Err() == nil {
			n, err = h.p.backend.Transfer(ctx, &r.Transfer)
		}
		h.c.mu.Lock()
		defer h.c.mu.Unlock()
		if h.requests[r.addr] != r {
			return
		}
		var se StatusError
		switch {
		case h.p.ctx.Err() != nil:
			r.status = int32(disconnected)
		case ctx.Err() != nil:
			r.status = -104
		case errors.As(err, &se):
			r.status = int32(se)
		case err != nil:
			r.status = int32(protocol)
		case r.Flags&2 != 0 && n < len(r.Data):
			r.status = -121
		}
		r.n = min(max(0, n), len(r.Data))
		h.done = append(h.done, r)
	}()
	return nil
}
func (h *handle) cancel(addr uint64) error {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	r := h.requests[addr]
	if r == nil {
		return syscall.EINVAL
	}
	r.cancel()
	return nil
}
func (h *handle) reap(m device.Memory, out uint64) error {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	if len(h.done) == 0 {
		return syscall.EAGAIN
	}
	r := h.done[0]
	var b [8]byte
	put := func(a uint64, v int) bool {
		le.PutUint32(b[:], uint32(v))
		return m.Write(a, b[:4])
	}
	failed := 0
	if r.Type == 1 {
		r.n = 0
		for i, p := range r.Packets {
			n := min(max(0, p.Actual), p.Length)
			if r.in() && n > 0 && !m.Write(r.buf+uint64(p.Offset), r.Data[p.Offset:p.Offset+n]) {
				return syscall.EFAULT
			}
			r.n += n
			if p.Status != 0 {
				failed++
			}
			a := r.addr + 56 + 12*uint64(i)
			if !put(a+4, n) || !put(a+8, int(p.Status)) {
				return syscall.EFAULT
			}
		}
	} else if r.in() && r.n > 0 && !m.Write(r.buf, r.Data[:r.n]) {
		return syscall.EFAULT
	}
	le.PutUint64(b[:], r.addr)
	if !m.Write(out, b[:]) || !put(r.addr+4, int(r.status)) || !put(r.addr+28, r.n) || !put(r.addr+40, failed) {
		return syscall.EFAULT
	}
	h.done[0] = nil
	h.done = h.done[1:]
	delete(h.requests, r.addr)
	h.c.pending--
	r.cancel()
	return nil
}
