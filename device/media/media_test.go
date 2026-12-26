package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/shibukawa/hwcamera"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type memory []byte

func (m memory) Read(off uint64, b []byte) bool {
	return off <= uint64(len(m)) && copy(b, m[off:]) == len(b)
}
func (m memory) Write(off uint64, b []byte) bool {
	return off <= uint64(len(m)) && copy(m[off:], b) == len(b)
}
func streams(t *testing.T, d *Devices) (device.File, device.File, device.File) {
	t.Helper()
	bus := device.New(vfs.New())
	if err := d.Register(bus); err != nil {
		t.Fatal(err)
	}
	open := func(name string) device.File {
		h, err := bus.Open(name, 2)
		if err != nil || h == nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(func() { h.Close() })
		return h
	}
	return open("/dev/snd/pcmC0D0p"), open("/dev/snd/pcmC0D0c"), open("/dev/video0")
}
func TestDeviceABI(t *testing.T) {
	d := New(Config{Playback: true, Microphone: true, Camera: true})
	defer d.Close()
	play, record, cam := streams(t, d)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := make(memory, 256)
	if _, err := cam.Ioctl(ctx, m, 0x80685600, 0); err != nil || !bytes.HasPrefix(m, []byte("podkit\x00")) {
		t.Fatal(err, m[:8])
	}
	if _, err := play.Ioctl(ctx, m, 0x80044100, 0); err != nil || binary.LittleEndian.Uint32(m) == 0 {
		t.Fatal(err)
	}
	f := soundFormat{rate: 48000, channels: 2, bytes: 1}
	input := &soundStream{soundFormat: f, buf: make([]int16, 16), wake: make(chan struct{}, 1), cancel: cancel}
	d.sound[0], d.sound[1] = input, input
	for _, b := range [][]byte{{0, 128, 64, 255}, {0, 128, 255, 127}} {
		if n, err := play.Write(b); n != 4 || err != nil {
			t.Fatal(n, err)
		}
		if n, err := record.Read(m[:4]); n != 4 || err != nil || !bytes.Equal(b, m[:4]) {
			t.Fatal(n, err, b, m[:4])
		}
		input.bytes = 2
	}
}
func TestCameraPacking(t *testing.T) {
	s := cameraStream{width: 4, height: 2, fourcc: nv12}
	frame := hwcamera.Frame{Width: 2, Height: 2, Planes: [][]byte{{1, 2, 0xee, 3, 4, 0xee}, {5, 6, 0xee}}, Strides: []int{3, 3}}
	b := make([]byte, 12)
	if !s.pack(b, &frame) || !bytes.Equal(b, []byte{1, 1, 2, 2, 3, 3, 4, 4, 5, 6, 5, 6}) {
		t.Fatalf("stride or scale %v", b)
	}
	frame.Planes[0] = nil
	if s.pack(b, &frame) {
		t.Fatal("short frame accepted")
	}
}
func TestNativeMedia(t *testing.T) {
	if os.Getenv("PODKIT_MEDIA_HARDWARE") != "1" {
		t.Skip("set PODKIT_MEDIA_HARDWARE=1 on a host with a camera, microphone and output")
	}
	d := New(Config{Playback: true, Microphone: true, Camera: true})
	defer d.Close()
	play, record, cam := streams(t, d)
	m := make(memory, 320*240*3/2)
	if _, err := play.Write(m[:480*4]); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(m[8:], 320)
	binary.LittleEndian.PutUint32(m[12:], 240)
	binary.LittleEndian.PutUint32(m[16:], nv12)
	if _, err := cam.Ioctl(t.Context(), m, 0xc0d05605, 0); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	haveMic, haveCamera := false, false
	for time.Now().Before(deadline) {
		if err := d.LastError(); err != nil {
			t.Fatal(err)
		}
		if n, _ := record.Read(m[:480*4]); n > 0 {
			haveMic = true
		}
		if n, _ := cam.Read(m); int(n) == len(m) {
			haveCamera = true
		}
		if haveMic && haveCamera {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("device timeout: microphone=%v camera=%v", haveMic, haveCamera)
}

func TestALSANegotiationAndTransfer(t *testing.T) {
	d := New(Config{Playback: true, Microphone: true, Camera: true})
	defer d.Close()
	p, c, _ := streams(t, d)
	m := make(memory, 2048)
	call := func(h device.File, req uint64) {
		t.Helper()
		if _, err := h.Ioctl(t.Context(), m, req, 0); err != nil {
			t.Fatalf("ioctl %#x: %v", req, err)
		}
	}
	le := binary.LittleEndian
	for i, v := range []uint32{8, 4, 1} {
		le.PutUint32(m[4+32*i:], v)
	}
	for i := range 12 {
		le.PutUint32(m[264+12*i:], ^uint32(0))
	}
	for k, v := range map[int]uint32{2: 2, 3: 48000, 5: 256, 9: 1024} {
		le.PutUint32(m[260+k*12:], v)
		le.PutUint32(m[264+k*12:], v)
	}
	call(p, 0xc2604110)
	if le.Uint32(m[260:]) != 16 || le.Uint32(m[272:]) != 32 {
		t.Fatal("unexpected PCM bits")
	}
	call(p, 0xc2604111)
	call(c, 0xc2604111)
	call(p, 0x4140)
	call(c, 0x4140)
	for i := range d.sound {
		if f := d.formats[i]; f.bytes != 2 || f.channels != 2 || f.rate != 48000 {
			t.Fatal(f)
		}
	}
	_, cancel := context.WithCancel(t.Context())
	defer cancel()
	st := &soundStream{soundFormat: d.formats[0], buf: make([]int16, 256), wake: make(chan struct{}, 1), cancel: cancel}
	d.sound = [2]*soundStream{st, st}
	copy(m[1024:], "12345678")
	le.PutUint64(m[8:], 1024)
	le.PutUint64(m[16:], 2)
	call(p, 0x40184150)
	if le.Uint64(m) != 2 {
		t.Fatal("frame count")
	}
	le.PutUint64(m[8:], 1500)
	call(c, 0x80184151)
	if le.Uint64(m) != 2 || string(m[1500:1508]) != "12345678" {
		t.Fatal(m[1500:1508])
	}
	call(p, 0x80984120)
	if le.Uint32(m) != 3 || le.Uint64(m[64:]) != 1024 {
		t.Fatal("status")
	}
}
