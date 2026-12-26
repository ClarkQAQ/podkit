// Package serial connects native system serial ports to guest ttyACM devices.
package serial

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

	native "go.bug.st/serial"

	"github.com/ClarkQAQ/podkit/device"
)

func Ports() ([]string, error) { return native.GetPortsList() }

type Controller struct {
	slots []*port
}
type port struct {
	path    string
	mu      sync.Mutex
	conn    native.Port
	mode    native.Mode
	input   bytes.Buffer
	refs    int
	flags   uint32
	changed chan struct{}
	quit    chan struct{}
	tx      chan []byte
	out     int
}

func New(paths []string) (*Controller, error) {
	if len(paths) < 1 || len(paths) > 4 {
		return nil, errors.New("serial needs one to four port paths")
	}
	c := new(Controller)
	for _, p := range paths {
		c.slots = append(c.slots, &port{path: p, mode: native.Mode{BaudRate: 9600, DataBits: 8}, flags: 0x8bd, changed: make(chan struct{}, 1)})
	}
	return c, nil
}

type State struct {
	Ports int   `json:"ports"`
	Open  []int `json:"open"`
}

func (c *Controller) Snapshot() State {
	s := State{Ports: len(c.slots), Open: []int{}}
	for i, p := range c.slots {
		p.mu.Lock()
		if p.conn != nil {
			s.Open = append(s.Open, i)
		}
		p.mu.Unlock()
	}
	return s
}
func (c *Controller) Restore(s State) error {
	if s.Ports != len(c.slots) {
		return errors.New("serial port count mismatch")
	}
	for _, i := range s.Open {
		if i < 0 || i >= len(c.slots) {
			return errors.New("invalid open serial port")
		}
		p := c.slots[i]
		p.mu.Lock()
		err := c.open(p)
		p.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}
func (c *Controller) open(p *port) error {
	if p.conn != nil {
		return nil
	}
	f, e := native.Open(p.path, &p.mode)
	if e != nil {
		return e
	}
	p.conn = f
	p.quit = make(chan struct{})
	p.tx = make(chan []byte, 256)
	p.out = 0
	p.input.Reset()
	q, tx := p.quit, p.tx
	go func() {
		b := make([]byte, 4096)
		for {
			n, e := f.Read(b)
			p.mu.Lock()
			if p.conn != f {
				p.mu.Unlock()
				return
			}
			for e == nil && p.input.Len()+n > 65536 {
				p.mu.Unlock()
				select {
				case <-q:
					return
				case <-p.changed:
				}
				p.mu.Lock()
				if p.conn != f {
					p.mu.Unlock()
					return
				}
			}
			if n > 0 {
				p.input.Write(b[:n])
			}
			if e != nil {
				c.hangup(p)
				p.mu.Unlock()
				return
			}
			p.mu.Unlock()
		}
	}()
	go func() {
		for {
			select {
			case <-q:
				return
			case b := <-tx:
				n, e := f.Write(b)
				p.mu.Lock()
				if p.conn != f {
					p.mu.Unlock()
					return
				}
				p.out -= len(b)
				if e != nil || n != len(b) {
					c.hangup(p)
					p.mu.Unlock()
					return
				}
				p.mu.Unlock()
			}
		}
	}()
	return nil
}
func (c *Controller) hangup(p *port) {
	if p.conn != nil {
		f := p.conn
		p.conn = nil
		close(p.quit)
		p.out = 0
		p.input.Reset()
		_ = f.Close()
	}
}
func (c *Controller) Close() error {
	for _, p := range c.slots {
		p.mu.Lock()
		if p.conn != nil {
			c.hangup(p)
		}
		p.mu.Unlock()
	}
	return nil
}

type tty struct {
	*port
	c *Controller
}

func (c *Controller) Register(bus *device.Bus) error {
	for i, p := range c.slots {
		err := bus.Register(fmt.Sprintf("/dev/ttyACM%d", i), func(int) (device.File, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if err := c.open(p); err != nil {
				return nil, err
			}
			p.refs++
			return &tty{p, c}, nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
func (p *tty) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refs--
	if p.refs == 0 {
		p.c.hangup(p.port)
	}
	return nil
}
func (p *tty) Poll() uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return device.Hup
	}
	var flags uint16
	if p.input.Len() > 0 {
		flags |= device.In
	}
	if p.out < 4096 && len(p.tx) < cap(p.tx) {
		flags |= device.Out
	}
	return flags
}
func (p *tty) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return 0, io.EOF
	}
	n, err := p.input.Read(b)
	if err == io.EOF {
		return 0, syscall.EAGAIN
	}
	select {
	case p.changed <- struct{}{}:
	default:
	}
	return n, err
}
func (p *tty) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return 0, syscall.EIO
	}
	n := min(len(b), 4096-p.out)
	if n == 0 {
		return 0, syscall.EAGAIN
	}
	select {
	case p.tx <- bytes.Clone(b[:n]):
		p.out += n
		return n, nil
	default:
		return 0, syscall.EAGAIN
	}
}

var rates = []int{0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000}

func (p *tty) Ioctl(_ context.Context, m device.Memory, req, arg uint64) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return 0, syscall.EIO
	}
	le := binary.LittleEndian
	var b [36]byte
	var value uint32
	switch req {
	case 0x5401: // TCGETS
		le.PutUint32(b[8:], p.flags)
		b[23] = 1 // VMIN
		if !m.Write(arg, b[:]) {
			return 0, syscall.EFAULT
		}
		return 0, nil
	case 0x5402, 0x5403, 0x5404: // TCSETS*
		if !m.Read(arg, b[:]) {
			return 0, syscall.EFAULT
		}
		flags := le.Uint32(b[8:])
		baud := flags & 15
		if flags&0x1000 != 0 {
			baud += 15
		}
		mode := native.Mode{BaudRate: rates[baud], DataBits: 5 + int(flags>>4&3), StopBits: native.OneStopBit}
		if mode.BaudRate == 0 {
			return 0, p.conn.SetDTR(false)
		}
		if flags&64 != 0 {
			mode.StopBits = native.TwoStopBits
		}
		if flags&256 != 0 {
			mode.Parity = native.EvenParity
			if flags&512 != 0 {
				mode.Parity = native.OddParity
			}
		}
		if err := p.conn.SetMode(&mode); err != nil {
			return 0, err
		}
		p.flags, p.mode = flags, mode
		if req == 0x5404 {
			p.input.Reset()
			return 0, p.conn.ResetInputBuffer()
		}
		return 0, nil
	case 0x5409: // TCSBRK
		if arg != 0 {
			return 0, p.conn.Drain()
		}
		return 0, p.conn.Break(250 * time.Millisecond)
	case 0x540b: // TCFLSH
		if arg > 2 {
			return 0, syscall.EINVAL
		}
		if arg != 1 {
			p.input.Reset()
			if err := p.conn.ResetInputBuffer(); err != nil {
				return 0, err
			}
		}
		if arg != 0 {
			return 0, p.conn.ResetOutputBuffer()
		}
		return 0, nil
	case 0x5411:
		value = uint32(p.out)
	case 0x541b:
		value = uint32(p.input.Len())
	case 0x5415:
		v, err := p.conn.GetModemStatusBits()
		if err != nil {
			return 0, err
		}
		if v.CTS {
			value |= 0x20
		}
		if v.DCD {
			value |= 0x40
		}
		if v.RI {
			value |= 0x80
		}
		if v.DSR {
			value |= 0x100
		}
	case 0x5416, 0x5417, 0x5418:
		if !m.Read(arg, b[:4]) {
			return 0, syscall.EFAULT
		}
		v := le.Uint32(b[:])
		if req == 0x5418 || v&2 != 0 {
			if err := p.conn.SetDTR(req != 0x5417 && v&2 != 0); err != nil {
				return 0, err
			}
		}
		if req == 0x5418 || v&4 != 0 {
			return 0, p.conn.SetRTS(req != 0x5417 && v&4 != 0)
		}
		return 0, nil
	default:
		return 0, syscall.ENOTTY
	}
	le.PutUint32(b[:], value)
	if !m.Write(arg, b[:4]) {
		return 0, syscall.EFAULT
	}
	return 0, nil
}

// SnapshotKey binds ttyACM numbering to the configured port paths.
func (c *Controller) SnapshotKey() (string, error) {
	paths := make([]string, len(c.slots))
	for i, p := range c.slots {
		p.mu.Lock()
		busy := p.conn != nil || p.out != 0 || p.input.Len() != 0
		paths[i] = p.path
		p.mu.Unlock()
		if busy {
			return "", fmt.Errorf("serial port %d has an active stream", i)
		}
	}
	return fmt.Sprintf("serial:%q", paths), nil
}
