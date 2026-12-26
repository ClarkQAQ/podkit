// Package usb serves PodKit's virtual USB host controller and attaches native devices.
package usb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"syscall"
	"time"

	"github.com/ClarkQAQ/podkit/device"
)

type Packet struct {
	Offset, Length, Actual int
	Status                 int32
}
type Transfer struct {
	Endpoint, Type, Flags byte
	MaxPacket             uint32
	Setup                 [8]byte
	Data                  []byte
	Packets               []Packet
}

func (t *Transfer) in() bool {
	if t.Type == 0 {
		return t.Setup[0]&128 != 0
	}
	return t.Endpoint&128 != 0
}

type Backend interface {
	// Speed returns the Linux usb_device_speed number (1 low, 2 full, 3 high, 5 SuperSpeed).
	Speed() uint32
	Transfer(context.Context, *Transfer) (int, error)
	Reset(context.Context) error
	Close() error
}
type StatusError int32

func (e StatusError) Error() string { return fmt.Sprintf("USB transfer status %d", int32(e)) }

const (
	disconnected StatusError = -108
	invalid      StatusError = -22
	protocol     StatusError = -71
)

type port struct {
	speed   uint32
	backend Backend
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	tail    map[byte]chan struct{}
}
type Controller struct {
	mu              sync.Mutex
	ports           []*port
	bus             *device.Bus
	pending, active int
	closed, probed  bool
}

func New(ports int) (*Controller, error) {
	if ports < 1 || ports > 8 {
		return nil, errors.New("USB supports 1 to 8 ports")
	}
	c := &Controller{ports: make([]*port, ports)}
	for i := range c.ports {
		c.ports[i] = &port{}
	}
	return c, nil
}
func name(slot int) string { return fmt.Sprintf("/dev/bus/usb/001/%03d", slot+2) }
func (c *Controller) Register(bus *device.Bus) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probed = true
	c.bus = bus
	for i, p := range c.ports {
		if p.backend != nil {
			if err := c.register(i, p); err != nil {
				return err
			}
		}
	}
	return nil
}
func (c *Controller) register(slot int, p *port) error {
	return c.bus.Register(name(slot), func(int) (device.File, error) {
		if p.ctx.Err() != nil {
			return nil, syscall.ENODEV
		}
		return &handle{c: c, p: p, requests: map[uint64]*urb{}}, nil
	})
}
func (c *Controller) Attach(slot int, b Backend) error {
	if b == nil {
		return errors.New("nil USB backend")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || slot < 0 || slot >= len(c.ports) || c.ports[slot].backend != nil {
		return errors.New("USB port unavailable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &port{speed: b.Speed(), backend: b, ctx: ctx, cancel: cancel, tail: map[byte]chan struct{}{}}
	if c.bus != nil {
		if err := c.register(slot, p); err != nil {
			cancel()
			return err
		}
	}
	c.ports[slot] = p
	if dev, ok := b.(*native); ok {
		dev.watchDisconnect(func() { go c.detach(slot, p) })
	}
	return nil
}
func (c *Controller) Detach(slot int) error { return c.detach(slot, nil) }
func (c *Controller) detach(slot int, expected *port) error {
	c.mu.Lock()
	if slot < 0 || slot >= len(c.ports) {
		c.mu.Unlock()
		return invalid
	}
	p := c.ports[slot]
	if p.backend == nil || expected != nil && expected != p {
		c.mu.Unlock()
		return nil
	}
	c.ports[slot] = &port{}
	c.active++
	p.cancel()
	if c.bus != nil {
		c.bus.Remove(name(slot))
	}
	c.mu.Unlock()
	p.wg.Wait()
	err := p.backend.Close()
	c.mu.Lock()
	c.active--
	c.mu.Unlock()
	return err
}
func (c *Controller) Close() error {
	c.mu.Lock()
	c.closed = true
	count := len(c.ports)
	c.mu.Unlock()
	var err error
	for i := range count {
		err = errors.Join(err, c.Detach(i))
	}
	return err
}

type handle struct {
	c        *Controller
	p        *port
	desc     *bytes.Reader
	requests map[uint64]*urb
	done     []*urb
}

func (h *handle) Close() error {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	for _, r := range h.requests {
		r.cancel()
	}
	h.c.pending -= len(h.requests)
	h.requests = nil
	h.done = nil
	return nil
}
func (h *handle) Poll() uint16 {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	if h.p.ctx.Err() != nil {
		return device.Hup
	}
	if len(h.done) > 0 {
		return device.Out
	}
	return 0
}
func (h *handle) Read(b []byte) (int, error) {
	if h.desc == nil {
		get := func(kind, index byte, size int) ([]byte, error) {
			t := &Transfer{Setup: [8]byte{0x80, 6, index, kind, 0, 0, byte(size), byte(size >> 8)}, Data: make([]byte, size)}
			n, err := h.transfer(h.p.ctx, t)
			return t.Data[:n], err
		}
		desc, err := get(1, 0, 18)
		if err != nil {
			return 0, err
		}
		if len(desc) == 18 {
			for i := byte(0); i < desc[17]; i++ {
				cfg, err := get(2, i, 65535)
				if err != nil {
					break
				}
				desc = append(desc, cfg...)
			}
		}
		h.desc = bytes.NewReader(desc)
	}
	return h.desc.Read(b)
}
func (h *handle) Write([]byte) (int, error) { return 0, syscall.EINVAL }
func (h *handle) transfer(ctx context.Context, t *Transfer) (int, error) {
	h.c.mu.Lock()
	if h.p.ctx.Err() != nil {
		h.c.mu.Unlock()
		return 0, syscall.ENODEV
	}
	h.beginTransfer()
	h.c.mu.Unlock()
	defer h.endTransfer()
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(h.p.ctx, cancel)
	defer stop()
	if t == nil {
		return 0, h.p.backend.Reset(op)
	}
	n, err := h.p.backend.Transfer(op, t)
	if n < 0 || n > len(t.Data) {
		return 0, io.ErrShortBuffer
	}
	if errors.Is(err, disconnected) {
		return 0, syscall.ENODEV
	}
	if errors.Is(err, StatusError(-32)) {
		return 0, syscall.EPIPE
	}
	if errors.Is(err, invalid) {
		return 0, syscall.EINVAL
	}
	return n, err
}

var le = binary.LittleEndian

func (h *handle) Ioctl(ctx context.Context, m device.Memory, req, arg uint64) (int64, error) {
	var b [24]byte
	t := &Transfer{}
	switch req {
	case 0x8038550a:
		return 0, h.submit(m, arg)
	case 0x550b:
		return 0, h.cancel(arg)
	case 0x4008550c, 0x4008550d:
		return 0, h.reap(m, arg)
	}
	if h.p.ctx.Err() != nil {
		return 0, syscall.ENODEV
	}
	switch req {
	case 0x8004551f:
		return int64(h.p.speed), nil
	case 0x8004551a:
		le.PutUint32(b[:], 0x11)
		if !m.Write(arg, b[:4]) {
			return 0, syscall.EFAULT
		}
		return 0, nil
	case 0x5514:
		_, err := h.transfer(ctx, nil)
		return 0, err
	case 0x8004550f, 0x80045510, 0x8108551b, 0x5516, 0x5517:
		// The native backend claims interfaces lazily on first transfer.
		return 0, nil
	case 0x80045505, 0x80045515, 0x80045503, 0x80085504:
		if !m.Read(arg, b[:4]) {
			return 0, syscall.EFAULT
		}
		switch req {
		case 0x80045505:
			t.Setup = [8]byte{0, 9, b[0]}
		case 0x80085504:
			if !m.Read(arg, b[:8]) {
				return 0, syscall.EFAULT
			}
			t.Setup = [8]byte{1, 11, b[4], 0, b[0]}
		default:
			t.Setup = [8]byte{2, 1, 0, 0, b[0]}
		}
		_, err := h.transfer(ctx, t)
		return 0, err
	case 0xc0185500, 0xc0185502: // usbdevfs_ctrltransfer / bulktransfer
		if !m.Read(arg, b[:]) {
			return 0, syscall.EFAULT
		}
		length := int(le.Uint16(b[6:]))
		if req == 0xc0185500 {
			copy(t.Setup[:], b[:8])
		} else {
			t.Type, t.Endpoint = 2, b[0]
			length = int(le.Uint32(b[4:]))
		}
		addr := le.Uint64(b[16:])
		if err := loadData(m, t, addr, length); err != nil {
			return 0, err
		}
		if timeout := le.Uint32(b[8:]); timeout != 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
			defer cancel()
		}
		n, err := h.transfer(ctx, t)
		if err == nil && t.in() && n > 0 && !m.Write(addr, t.Data[:n]) {
			return 0, syscall.EFAULT
		}
		return int64(n), err
	default:
		return 0, syscall.ENOTTY
	}
}
func loadData(m device.Memory, t *Transfer, addr uint64, size int) error {
	if size < 0 || size > 0x7fffffff {
		return syscall.EINVAL
	}
	t.Data = make([]byte, size)
	if size != 0 && !t.in() && !m.Read(addr, t.Data) {
		return syscall.EFAULT
	}
	return nil
}

// beginTransfer runs with the controller lock held. Releasing an fd cancels
// its submitted requests, but the backend can still be processing them.
func (h *handle) beginTransfer() {
	h.c.active++
	h.p.wg.Add(1)
}
func (h *handle) endTransfer() {
	h.c.mu.Lock()
	h.c.active--
	h.c.mu.Unlock()
	h.p.wg.Done()
}
