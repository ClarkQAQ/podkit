package usb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type memFixture []byte

func (m memFixture) Read(off uint64, b []byte) bool {
	return off <= uint64(len(m)) && copy(b, m[off:]) == len(b)
}
func (m memFixture) Write(off uint64, b []byte) bool {
	return off <= uint64(len(m)) && copy(m[off:], b) == len(b)
}

type loop struct {
	mu   sync.Mutex
	data []byte
}

func (*loop) Reset(context.Context) error { return nil }
func (*loop) Close() error                { return nil }
func (*loop) Speed() uint32               { return 3 }
func (l *loop) Transfer(ctx context.Context, t *Transfer) (int, error) {
	if t.Endpoint == 0x83 {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if t.Type == 0 {
		return copy(t.Data, []byte{18, 1, 0, 2}), nil
	}
	if t.in() {
		copy(t.Data, l.data)
	} else {
		l.data = append([]byte(nil), t.Data...)
	}
	for i := range t.Packets {
		t.Packets[i].Actual = t.Packets[i].Length
	}
	return len(t.Data), nil
}
func TestTransferABI(t *testing.T) {
	c, err := New(4)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := vfs.New()
	bus := device.New(f)
	if err := c.Register(bus); err != nil {
		t.Fatal(err)
	}
	if err := c.Attach(0, &loop{}); err != nil {
		t.Fatal(err)
	}
	h, err := bus.Open("/dev/bus/usb/001/002", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	desc := make([]byte, 4)
	if n, err := h.Read(desc); n != 4 || err != nil || !bytes.Equal(desc, []byte{18, 1, 0, 2}) {
		t.Fatal(n, desc, err)
	}
	m := make(memFixture, 2048)
	ioctl := func(req, arg uint64) int64 {
		t.Helper()
		n, err := h.Ioctl(t.Context(), m, req, arg)
		if err != nil {
			t.Fatalf("ioctl %#x: %v", req, err)
		}
		return n
	}
	ioctl(0x8004550f, 0)
	le := binary.LittleEndian
	copy(m[512:], "abcdefgh")
	le.PutUint32(m, 1)
	le.PutUint32(m[4:], 8)
	le.PutUint64(m[16:], 512)
	if n := ioctl(0xc0185502, 0); n != 8 {
		t.Fatal(n)
	}
	le.PutUint32(m, 0x81)
	le.PutUint64(m[16:], 600)
	if n := ioctl(0xc0185502, 0); n != 8 || string(m[600:608]) != "abcdefgh" {
		t.Fatal(n, m[600:608])
	}

	submit := func(typ, ep byte) {
		b := m[16:96]
		clear(b)
		b[0], b[1] = typ, ep
		le.PutUint64(b[16:], 768)
		le.PutUint32(b[24:], 8)
		if typ == 0 {
			le.PutUint32(b[36:], 2)
			le.PutUint32(b[56:], 4)
			le.PutUint32(b[68:], 4)
		}
		ioctl(0x8038550a, 16)
	}
	reap := func(status int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			_, err := h.Ioctl(t.Context(), m, 0x4008550d, 1024)
			if err == nil {
				break
			}
			if !errors.Is(err, syscall.EAGAIN) || time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
		}
		if le.Uint64(m[1024:]) != 16 || int32(le.Uint32(m[20:])) != status {
			t.Fatalf("completion %x", m[16:72])
		}
	}
	submit(0, 0x81)
	reap(0)
	if le.Uint32(m[76:]) != 4 || le.Uint32(m[88:]) != 4 || !bytes.Equal(m[768:776], m[512:520]) {
		t.Fatal("iso lengths/data")
	}
	submit(1, 0x83)
	if _, err := c.SnapshotKey(); err == nil {
		t.Fatal("accepted pending URB")
	}
	ioctl(0x550b, 16)
	reap(-104)
	submit(1, 0x83)
	if err := c.Detach(0); err != nil {
		t.Fatal(err)
	}
	reap(-108)
	if h.Poll() != device.Hup {
		t.Fatal("missing hotplug notification")
	}
	if _, err := f.Lookup(name(0), true); !errors.Is(err, syscall.ENOENT) {
		t.Fatal(err)
	}
}

type waitingBackend struct {
	loop
	entered chan struct{}
}

func (b *waitingBackend) Transfer(ctx context.Context, _ *Transfer) (int, error) {
	close(b.entered)
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestSnapshotKey(t *testing.T) {
	c, err := New(2)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	empty, err := c.SnapshotKey()
	if err != nil || empty == "" {
		t.Fatal(empty, err)
	}
	b := &waitingBackend{entered: make(chan struct{})}
	if err = c.Attach(0, b); err != nil {
		t.Fatal(err)
	}
	key, err := c.SnapshotKey()
	if err != nil || key == empty {
		t.Fatal(key, err)
	}
	h := &handle{c: c, p: c.ports[0]}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.transfer(ctx, &Transfer{})
	}()
	select {
	case <-b.entered:
	case <-time.After(time.Second):
		t.Fatal("transfer did not start")
	}
	if _, err = c.SnapshotKey(); err == nil {
		t.Fatal("accepted active USB transfer")
	}
	cancel()
	<-done
	if k, err := c.SnapshotKey(); err != nil || k != key {
		t.Fatal(k, err)
	}
	if err = c.Detach(0); err != nil {
		t.Fatal(err)
	}
	if err = c.Attach(1, b); err != nil {
		t.Fatal(err)
	}
	if k, err := c.SnapshotKey(); err != nil || k == key || k == empty {
		t.Fatal(k, err)
	}
}
