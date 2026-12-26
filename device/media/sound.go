package media

import (
	"context"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClarkQAQ/podkit/device/media/internal/audio"
)

type outputFactory func(audio.Config) (audio.Output, error)
type inputFactory func(context.Context, audio.Config) (audio.Input, error)

type soundFormat struct{ rate, channels, bytes int }

func (d *Devices) stopSound(i int, drain bool) {
	s := d.sound[i]
	if s == nil {
		return
	}
	if i == playback && drain {
		s.drain.Store(true)
		s.signal()
	} else {
		s.cancel()
	}
	d.sound[i] = nil
}

func (d *Devices) configure(i int, format soundFormat) {
	d.stopSound(i, false)
	d.formats[i] = format
}

func (d *Devices) startSound(i int) {
	if d.sound[i] != nil || d.formats[i].rate == 0 {
		return
	}
	ctx, cancel := context.WithCancel(d.ctx)
	f := d.formats[i]
	s := &soundStream{soundFormat: f, cancel: cancel, buf: make([]int16, (f.rate/4)*f.channels), wake: make(chan struct{}, 1)}
	d.sound[i] = s
	d.running.Add(1)
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer d.running.Add(-1)
		var err error
		if i == 0 {
			err = s.play(ctx, d.cfg.OutputID, d.openOutput)
		} else {
			err = s.capture(ctx, d.cfg.InputID, d.openInput)
		}
		if err != nil && ctx.Err() == nil {
			s.failed.Store(true)
			d.report("audio", err)
		}
		cancel()
	}()
}

type soundStream struct {
	soundFormat
	cancel         context.CancelFunc
	mu             sync.Mutex
	buf            []int16
	head, n        int
	wake           chan struct{}
	hardwareFrames atomic.Int64
	drain          atomic.Bool
	failed         atomic.Bool
}

func (s *soundStream) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// push keeps complete interleaved frames and bounds latency if the host stalls.
func (s *soundStream) push(in []int16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(in) >= len(s.buf) {
		in = in[len(in)-len(s.buf):]
		s.head = 0
		s.n = 0
	}
	if extra := s.n + len(in) - len(s.buf); extra > 0 {
		s.head = (s.head + extra) % len(s.buf)
		s.n -= extra
	}
	tail := (s.head + s.n) % len(s.buf)
	n := copy(s.buf[tail:], in)
	copy(s.buf, in[n:])
	s.n += len(in)
	s.signal()
}
func (s *soundStream) pop(out []int16) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := min(s.n, len(out))
	n := copy(out[:k], s.buf[s.head:])
	copy(out[n:k], s.buf[:k-n])
	s.head = (s.head + k) % len(s.buf)
	s.n -= k
	return k
}
func (s *soundStream) queued() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n/s.channels + int(s.hardwareFrames.Load())
}
func (s *soundStream) write(b []byte) int {
	n := len(b) / (s.bytes * s.channels) * s.channels
	if n == 0 {
		return s.queued()
	}
	p := make([]int16, n)
	for i := range p {
		if s.bytes == 1 {
			p[i] = (int16(b[i]) - 128) << 8
		} else {
			p[i] = int16(binary.LittleEndian.Uint16(b[i*2:]))
		}
	}
	s.push(p)
	return s.queued()
}
func (s *soundStream) read(b []byte) int {
	n := len(b) / (s.bytes * s.channels) * s.channels
	if n == 0 {
		return 0
	}
	p := make([]int16, n)
	n = s.pop(p)
	for i, v := range p[:n] {
		if s.bytes == 1 {
			b[i] = byte((int32(v) >> 8) + 128)
		} else {
			binary.LittleEndian.PutUint16(b[i*2:], uint16(v))
		}
	}
	return n * s.bytes
}
func (s *soundStream) config(id string) audio.Config {
	return audio.Config{DeviceID: id, Format: audio.Format{SampleRate: s.rate, Channels: s.channels}}
}
func (s *soundStream) play(ctx context.Context, id string, open outputFactory) error {
	o, e := open(s.config(id))
	if e != nil {
		return e
	}
	defer o.Close()
	b := make([]int16, max(1, s.rate/100)*s.channels)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.hardwareFrames.Store(int64(o.Stats().Buffered))
		n := s.pop(b)
		if n > 0 {
			written, err := o.Write(ctx, b[:n])
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			continue
		}
		var refresh <-chan time.Time
		if s.hardwareFrames.Load() > 0 {
			refresh = time.After(5 * time.Millisecond)
		} else if s.drain.Load() {
			return nil
		}
		select {
		case <-s.wake:
		case <-refresh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
func (s *soundStream) capture(ctx context.Context, id string, open inputFactory) error {
	in, e := open(ctx, s.config(id))
	if e != nil {
		return e
	}
	defer in.Close()
	b := make([]int16, max(1, s.rate/100)*s.channels)
	for {
		n, e := in.Read(ctx, b)
		if e != nil {
			return e
		}
		if n > 0 {
			s.push(b[:n])
		}
	}
}
