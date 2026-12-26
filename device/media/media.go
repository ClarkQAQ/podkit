// Package media serves PodKit's ALSA playback/capture and raw V4L2 camera
// streams with the native audio and camera APIs of Windows, macOS and Linux.
package media

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/device/media/internal/audio"
)

type Config struct {
	Playback, Microphone, Camera bool
	OutputID, InputID, CameraID  string
	// OnError is called asynchronously when a native device fails to open or stream.
	OnError func(error)
}
type Devices struct {
	openOutput             outputFactory
	openInput              inputFactory
	soundProbed, camProbed bool
	open                   [2]bool
	cfg                    Config
	ctx                    context.Context
	cancel                 context.CancelFunc
	mu                     sync.Mutex
	closed                 bool
	wg                     sync.WaitGroup
	running                atomic.Int32
	errMu                  sync.Mutex
	lastErr                error
	sound                  [2]*soundStream
	formats                [2]soundFormat
	cam                    *cameraStream
}

func New(cfg Config) *Devices {
	ctx, cancel := context.WithCancel(context.Background())
	return &Devices{cfg: cfg, ctx: ctx, cancel: cancel, openOutput: audio.OpenOutput, openInput: audio.OpenInput}
}
func (d *Devices) report(name string, e error) {
	err := fmt.Errorf("%s: %w", name, e)
	d.errMu.Lock()
	d.lastErr = err
	d.errMu.Unlock()
	if d.cfg.OnError != nil {
		go d.cfg.OnError(err)
	}
}
func (d *Devices) LastError() error { d.errMu.Lock(); defer d.errMu.Unlock(); return d.lastErr }
func (d *Devices) Close() error {
	d.mu.Lock()
	d.closed = true
	d.cancel()
	d.mu.Unlock()
	d.wg.Wait()
	return nil
}

const (
	playback = iota
	capture
	camera
	control
)

type stream struct {
	state               uint32
	frames              uint64
	buffer              uint32
	d                   *Devices
	kind                int
	width, height, code uint32
	rate, scale         uint32
}

func (d *Devices) Register(bus *device.Bus) error {
	for kind, name := range []string{"/dev/snd/pcmC0D0p", "/dev/snd/pcmC0D0c", "/dev/video0", "/dev/snd/controlC0"} {
		if kind == playback && !d.cfg.Playback || kind == capture && !d.cfg.Microphone || kind == camera && !d.cfg.Camera || kind == control && !d.cfg.Playback && !d.cfg.Microphone {
			continue
		}
		err := bus.Register(name, func(int) (device.File, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.closed {
				return nil, syscall.ENODEV
			}
			if kind == camera {
				d.camProbed = true
			} else {
				d.soundProbed = true
				if kind < camera {
					if d.open[kind] {
						return nil, syscall.EBUSY
					}
					d.open[kind] = true
					d.configure(kind, soundFormat{48000, 2, 2})
				}
			}
			return &stream{d: d, kind: kind, width: 640, height: 480, code: nv12, rate: 30, scale: 1, buffer: 12000}, nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *stream) Close() error {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if s.kind < camera {
		d.open[s.kind] = false
		d.configure(s.kind, soundFormat{})
	} else if s.kind == camera && d.cam != nil {
		d.cam.cancel()
		d.cam = nil
	}
	return nil
}
func (s *stream) Poll() uint16 {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return device.Hup
	}
	switch s.kind {
	case playback:
		st := d.sound[playback]
		if st == nil || st.failed.Load() || st.queued() < min(int(s.buffer), len(st.buf)/st.channels) {
			return device.Out
		}
	case capture:
		if d.sound[1] == nil || d.sound[1].failed.Load() || d.sound[1].queued() > 0 {
			return device.In
		}
	case camera:
		if d.cam == nil {
			return device.In
		}
		d.cam.mu.Lock()
		defer d.cam.mu.Unlock()
		if len(d.cam.latest) > 0 {
			return device.In
		}
	}
	return 0
}
func (s *stream) Read(b []byte) (int, error) {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, syscall.ENODEV
	}
	var n int
	switch s.kind {
	case capture:
		d.startSound(capture)
		if d.sound[capture] != nil {
			if d.sound[capture].failed.Load() {
				return 0, syscall.EIO
			}
			n = d.sound[capture].read(b)
		}
	case camera:
		if d.cam == nil {
			s.start()
		}
		if d.cam != nil {
			n = d.cam.copyFrame(b)
		}
	default:
		return 0, syscall.EBADF
	}
	if n == 0 && len(b) > 0 {
		return 0, syscall.EAGAIN
	}
	return n, nil
}
func (s *stream) start() {
	s.d.startCamera(s.code, int(s.width), int(s.height), float64(s.rate)/float64(s.scale))
}
func (s *stream) Write(b []byte) (int, error) {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, syscall.ENODEV
	}
	if s.kind != playback {
		return 0, syscall.EBADF
	}
	d.startSound(playback)
	out := d.sound[playback]
	if out == nil {
		return 0, syscall.EINVAL
	}
	if out.failed.Load() {
		return 0, syscall.EIO
	}
	frame := out.channels * out.bytes
	if len(b)%frame != 0 {
		return 0, syscall.EINVAL
	}
	out.write(b)
	return len(b), nil
}
