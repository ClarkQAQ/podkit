// Package bluetooth connects the Linux guest HCI transport to H4 controllers.
package bluetooth

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"syscall"

	"go.bug.st/serial"

	"github.com/ClarkQAQ/podkit/device"
)

const (
	BusVirtual byte = 0
	BusUSB     byte = 1
	BusUART    byte = 3
)

type serialTransport struct {
	serial.Port
	path string
	baud int
}

func OpenSerial(path string, baud int) (io.ReadWriteCloser, error) {
	p, err := serial.Open(path, &serial.Mode{BaudRate: baud, DataBits: 8, StopBits: serial.OneStopBit})
	if err != nil {
		return nil, err
	}
	return &serialTransport{p, path, baud}, nil
}

type attachment struct {
	receiving atomic.Bool
	stream    io.ReadWriteCloser
	bus       byte
	tx        chan []byte
	done      chan struct{}
}
type Device struct {
	mu       sync.Mutex
	cond     *sync.Cond
	current  *attachment
	id, last uint16
	rx       [][]byte

	probed, closed bool
	txCount        int

	wg sync.WaitGroup
}

func New() *Device { d := &Device{}; d.cond = sync.NewCond(&d.mu); return d }
func (d *Device) next() {
	d.last++
	if d.last == 0 {
		d.last = 1
	}
	d.id = d.last
}
func (d *Device) Attach(s io.ReadWriteCloser, bus byte) error {
	if s == nil {
		return errors.New("nil Bluetooth transport")
	}
	d.mu.Lock()
	if d.closed || d.current != nil {
		d.mu.Unlock()
		return errors.New("Bluetooth transport unavailable")
	}
	a := &attachment{stream: s, bus: bus, tx: make(chan []byte, 64), done: make(chan struct{})}
	d.current = a
	d.next()
	d.rx = nil
	d.txCount = 0
	d.wg.Add(2)
	d.mu.Unlock()
	go d.reader(a)
	go d.writer(a)
	return nil
}
func (d *Device) remove(a *attachment) error {
	d.mu.Lock()
	if a == nil || d.current != a {
		d.mu.Unlock()
		return nil
	}
	d.current = nil
	d.id = 0
	d.rx = nil
	d.txCount = 0
	close(a.done)
	d.cond.Broadcast()
	d.mu.Unlock()
	e := a.stream.Close()
	return e
}
func (d *Device) Detach() error { d.mu.Lock(); a := d.current; d.mu.Unlock(); return d.remove(a) }
func (d *Device) Close() error {
	d.mu.Lock()
	d.closed = true
	a := d.current
	d.mu.Unlock()
	e := d.remove(a)
	d.wg.Wait()
	return e
}
func readH4(stream io.Reader) ([]byte, error) {
	var h [5]byte
	if _, e := io.ReadFull(stream, h[:1]); e != nil {
		return nil, e
	}
	var header int
	switch h[0] {
	case 1, 3:
		header = 3
	case 2, 5:
		header = 4
	case 4:
		header = 2
	default:
		return nil, errors.New("invalid H4 packet type")
	}
	if _, e := io.ReadFull(stream, h[1:1+header]); e != nil {
		return nil, e
	}
	n := int(h[header])
	if h[0] == 2 || h[0] == 5 {
		n = int(binary.LittleEndian.Uint16(h[3:]))
		if h[0] == 5 {
			n &= 0x3fff
		}
	}
	p := make([]byte, 1+header+n)
	copy(p, h[:header+1])
	_, e := io.ReadFull(stream, p[header+1:])
	return p, e
}
func (d *Device) reader(a *attachment) {
	defer d.wg.Done()
	defer d.remove(a)
	for {
		p, e := readH4(a)
		if e != nil {
			return
		}
		d.mu.Lock()
		for d.current == a && len(d.rx) >= 256 {
			d.cond.Wait()
		}
		if d.current != a {
			d.mu.Unlock()
			return
		}
		d.rx = append(d.rx, p)
		a.receiving.Store(false)
		d.mu.Unlock()
	}
}
func (d *Device) writer(a *attachment) {
	defer d.wg.Done()
	defer d.remove(a)
	for {
		select {
		case <-a.done:
			return
		case p := <-a.tx:
			for len(p) > 0 {
				n, e := a.stream.Write(p)
				if e != nil || n == 0 {
					return
				}
				p = p[n:]
			}
			d.mu.Lock()
			if d.current != a {
				d.mu.Unlock()
				return
			}
			d.txCount--
			d.mu.Unlock()
		}
	}
}
func (d *Device) SaveState(dst map[string]json.RawMessage) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.probed {
		dst["bluetooth"] = json.RawMessage("null")
	} else {
		dst["bluetooth"], _ = json.Marshal(struct {
			Last uint16 `json:"lastId"`
		}{d.last})
	}
	return nil
}
func (d *Device) RestoreState(src map[string]json.RawMessage) error {
	b := src["bluetooth"]
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var s struct {
		Last uint16 `json:"lastId"`
	}
	if e := json.Unmarshal(b, &s); e != nil {
		return e
	}
	d.mu.Lock()
	d.probed = true
	d.last = max(d.last, s.Last)
	if d.current != nil {
		d.next()
		d.rx = nil
		d.cond.Broadcast()
	}
	d.mu.Unlock()
	return nil
}

// A file refers to one H4 transport generation. After hot unplug it must not
// route packets to a new controller attached in the same slot.
type hci struct {
	d  *Device
	id uint16
}

func (d *Device) Register(bus *device.Bus) error {
	return bus.Register("/dev/hci0", func(int) (device.File, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.probed = true
		if d.current == nil {
			return nil, syscall.ENODEV
		}
		return &hci{d, d.id}, nil
	})
}
func (h *hci) Close() error { return nil }
func (h *hci) Poll() uint16 {
	d := h.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.id != h.id {
		return device.Hup
	}
	var out uint16
	if len(d.rx) > 0 {
		out |= device.In
	}
	if d.txCount < cap(d.current.tx) {
		out |= device.Out
	}
	return out
}
func (h *hci) Read(b []byte) (int, error) {
	d := h.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.id != h.id {
		return 0, syscall.ENODEV
	}
	if len(d.rx) == 0 {
		return 0, syscall.EAGAIN
	}
	p := d.rx[0]
	d.rx[0] = nil
	d.rx = d.rx[1:]
	d.cond.Signal()
	return copy(b, p), nil
}
func (h *hci) Write(b []byte) (int, error) {
	d := h.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.id != h.id {
		return 0, syscall.ENODEV
	}
	if len(b) < 2 {
		return 0, syscall.EINVAL
	}
	if d.txCount >= cap(d.current.tx) {
		return 0, syscall.EAGAIN
	}
	d.current.tx <- append([]byte(nil), b...)
	d.txCount++
	return len(b), nil
}
func (h *hci) Ioctl(_ context.Context, m device.Memory, req, arg uint64) (int64, error) {
	d := h.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.id != h.id {
		return 0, syscall.ENODEV
	}
	var b []byte
	switch req {
	case 0x541b: // FIONREAD
		b = make([]byte, 4)
		if len(d.rx) > 0 {
			binary.LittleEndian.PutUint32(b, uint32(len(d.rx[0])))
		}
	case 0x800448d2: // HCIGETDEVLIST
		b = make([]byte, 12)
		b[0], b[8] = 1, 1
	case 0x800448d3: // HCIGETDEVINFO
		b = make([]byte, 92)
		copy(b[2:], "hci0")
		b[16], b[20] = 1, d.current.bus
	default:
		return 0, syscall.ENOTTY
	}
	if !m.Write(arg, b) {
		return 0, syscall.EFAULT
	}
	return 0, nil
}

// Read distinguishes the idle transport reader from a partially received H4 packet.
func (a *attachment) Read(b []byte) (int, error) {
	n, err := a.stream.Read(b)
	if n > 0 {
		a.receiving.Store(true)
	}
	return n, err
}

// SnapshotKey excludes HCI generation IDs, which change on every reattach.
func (d *Device) SnapshotKey() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return "", errors.New("Bluetooth device closed")
	}
	a := d.current
	if a == nil {
		return "bluetooth:detached", nil
	}
	if d.txCount != 0 || len(d.rx) != 0 || a.receiving.Load() {
		return "", errors.New("Bluetooth packets pending")
	}
	key := fmt.Sprintf("bluetooth:%d:%T", a.bus, a.stream)
	switch s := a.stream.(type) {
	case *serialTransport:
		key += fmt.Sprintf(":%q:%d", s.path, s.baud)
	case *centralConn:
		l := s.controller
		if !l.mu.TryLock() {
			return "", errors.New("Bluetooth central busy")
		}
		defer l.mu.Unlock()
		if l.stopScan != nil || l.pending != nil || len(l.links) != 0 {
			return "", errors.New("Bluetooth scan or connection active")
		}
	case interface{ SnapshotKey() (string, error) }:
		id, err := s.SnapshotKey()
		if err != nil {
			return "", err
		}
		key += ":" + id
	}
	return key, nil
}
