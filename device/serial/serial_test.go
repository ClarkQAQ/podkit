package serial

import (
	"encoding/binary"
	"testing"

	native "go.bug.st/serial"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type stub struct {
	native.Port
	mode native.Mode
}

func (s *stub) SetMode(v *native.Mode) error { s.mode = *v; return nil }
func (s *stub) Close() error                 { return nil }

type termios [36]byte

func (m *termios) Read(a uint64, b []byte) bool  { return a == 0 && copy(b, m[:]) == len(b) }
func (m *termios) Write(a uint64, b []byte) bool { return a == 0 && copy(m[:], b) == len(b) }

func TestTerminal(t *testing.T) {
	c, err := New([]string{"test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := c.slots[0]
	s := new(stub)
	p.conn = s
	p.tx = make(chan []byte, 1)
	p.quit = make(chan struct{})
	bus := device.New(vfs.New())
	if err = c.Register(bus); err != nil {
		t.Fatal(err)
	}
	h, err := bus.Open("/dev/ttyACM0", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err = h.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	p.input.Write(<-p.tx)
	if h.Poll()&device.In == 0 {
		t.Fatal("missing input")
	}
	b := make([]byte, 5)
	if n, err := h.Read(b); err != nil || n != 5 || string(b) != "hello" {
		t.Fatal(n, b, err)
	}
	m := new(termios)
	binary.LittleEndian.PutUint32(m[8:], 0x1032)
	if _, err = h.Ioctl(t.Context(), m, 0x5402, 0); err != nil {
		t.Fatal(err)
	}
	if s.mode.BaudRate != 115200 || s.mode.DataBits != 8 {
		t.Fatal(s.mode)
	}
}

func TestSnapshotKey(t *testing.T) {
	c, err := New([]string{"port a", "port b"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	key, err := c.SnapshotKey()
	if err != nil || key == "" {
		t.Fatal(key, err)
	}
	other, err := New([]string{"port b", "port a"})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if k, err := other.SnapshotKey(); err != nil || k == key {
		t.Fatal(k, err)
	}
	c.slots[0].input.WriteByte(1)
	if _, err := c.SnapshotKey(); err == nil {
		t.Fatal("accepted unread serial input")
	}
	c.slots[0].input.Reset()
	c.slots[1].out = 3
	if _, err := c.SnapshotKey(); err == nil {
		t.Fatal("accepted pending serial output")
	}
	c.slots[1].out = 0
	if k, err := c.SnapshotKey(); err != nil || k != key {
		t.Fatal(k, err)
	}
}
