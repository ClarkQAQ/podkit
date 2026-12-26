package audio

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// Load libasound on first use. Headless guests need no host audio libraries.
type alsaAPI struct {
	open                               func(*uintptr, string, int32, int32) int32
	configure                          func(uintptr, int32, int32, uint32, uint32, int32, uint32) int32
	start, prepare, state, drop, close func(uintptr) int32
	delay                              func(uintptr, *int64) int32
	wait                               func(uintptr, int32) int32
	write, read                        func(uintptr, *int16, uint64) int64
	hints                              func(int32, string, ***byte) int32
	hint                               func(*byte, string) *byte
	freeHints                          func(**byte) int32
	free                               func(*byte)
}

var loadALSA = sync.OnceValues(func() (*alsaAPI, error) {
	h, err := purego.Dlopen("libasound.so.2", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load ALSA: %w", err)
	}
	a := new(alsaAPI)
	for symbol, target := range map[string]any{
		"snd_pcm_open":              &a.open,
		"snd_pcm_set_params":        &a.configure,
		"snd_pcm_start":             &a.start,
		"snd_pcm_prepare":           &a.prepare,
		"snd_pcm_state":             &a.state,
		"snd_pcm_drop":              &a.drop,
		"snd_pcm_close":             &a.close,
		"snd_pcm_delay":             &a.delay,
		"snd_pcm_wait":              &a.wait,
		"snd_pcm_writei":            &a.write,
		"snd_pcm_readi":             &a.read,
		"snd_device_name_hint":      &a.hints,
		"snd_device_name_get_hint":  &a.hint,
		"snd_device_name_free_hint": &a.freeHints,
		"free":                      &a.free,
	} {
		address, err := purego.Dlsym(h, symbol)
		if err != nil {
			purego.Dlclose(h)
			return nil, fmt.Errorf("ALSA %s: %w", symbol, err)
		}
		purego.RegisterFunc(target, address)
	}
	return a, nil
})

func devices(kind Kind) ([]Device, error) {
	a, err := loadALSA()
	if err != nil {
		return nil, err
	}
	return a.devices(kind)
}

func (a *alsaAPI) devices(kind Kind) ([]Device, error) {
	var list **byte
	if rc := a.hints(-1, "pcm", &list); rc < 0 {
		return nil, syscall.Errno(-rc)
	}
	if list == nil {
		return nil, nil
	}
	defer a.freeHints(list)
	var result []Device
	for ptr := unsafe.Pointer(list); ; ptr = unsafe.Add(ptr, unsafe.Sizeof(list)) {
		h := *(**byte)(ptr)
		if h == nil {
			break
		}
		get := func(key string) string {
			p := a.hint(h, key)
			if p == nil {
				return ""
			}
			defer a.free(p)
			return unix.BytePtrToString(p)
		}
		dir := get("IOID")
		if kind == Playback && dir == "Input" || kind == Capture && dir == "Output" {
			continue
		}
		id := get("NAME")
		if id == "" {
			continue
		}
		name := strings.Join(strings.Fields(get("DESC")), " ")
		if name == "" {
			name = id
		}
		result = append(result, Device{ID: id, Name: name, Default: id == "default"})
	}
	return result, nil
}

type alsaStream struct {
	api      *alsaAPI
	pcm      uintptr
	channels int
}

func openOutput(cfg Config) (Output, error) {
	s, err := openPCM(Playback, cfg)
	if err != nil {
		return nil, err
	}
	return s, nil
}
func openInput(ctx context.Context, cfg Config) (Input, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := openPCM(Capture, cfg)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func openPCM(kind Kind, cfg Config) (*alsaStream, error) {
	a, err := loadALSA()
	if err != nil {
		return nil, err
	}
	return a.stream(kind, cfg)
}

func (a *alsaAPI) stream(kind Kind, cfg Config) (*alsaStream, error) {
	const (
		nonblocking = 1
		s16le       = 2
		interleaved = 3
		latencyUS   = 50000
	)
	id := cfg.DeviceID
	if id == "" {
		id = "default"
	}
	s := &alsaStream{api: a, channels: cfg.Format.Channels}
	if rc := a.open(&s.pcm, id, int32(kind), nonblocking); rc < 0 {
		return nil, fmt.Errorf("open ALSA %q: %w", id, syscall.Errno(-rc))
	}
	if rc := a.configure(s.pcm, s16le, interleaved, uint32(s.channels), uint32(cfg.Format.SampleRate), 1, latencyUS); rc < 0 {
		a.close(s.pcm)
		return nil, fmt.Errorf("configure ALSA %q: %w", id, syscall.Errno(-rc))
	}
	return s, nil
}

func (s *alsaStream) Write(ctx context.Context, p []int16) (int, error) {
	return s.transfer(ctx, p, true)
}
func (s *alsaStream) Read(ctx context.Context, p []int16) (int, error) {
	return s.transfer(ctx, p, false)
}

func (s *alsaStream) transfer(ctx context.Context, p []int16, write bool) (int, error) {
	if s.pcm == 0 {
		return 0, syscall.EBADF
	}
	if len(p)%s.channels != 0 {
		return 0, syscall.EINVAL
	}
	transfer := s.api.read
	if write {
		transfer = s.api.write
	}
	for n := 0; n < len(p); {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		frames := (len(p) - n) / s.channels
		rc := transfer(s.pcm, &p[n], uint64(frames))
		if rc > 0 {
			if rc > int64(frames) {
				return n, syscall.EIO
			}
			n += int(rc) * s.channels
			if !write {
				return n, nil
			}
			// ALSA may defer playback until several periods have accumulated.
			// Explicitly start short writes so DRAIN also works for a single period.
			const prepared = 2
			if s.api.state(s.pcm) == prepared {
				if status := s.api.start(s.pcm); status < 0 {
					return n, syscall.Errno(-status)
				}
			}
			continue
		}
		if rc == 0 || rc == -int64(syscall.EAGAIN) {
			rc = int64(s.api.wait(s.pcm, 10))
			if rc >= 0 {
				continue
			}
		}
		const suspended = 86 // Linux ESTRPIPE
		switch syscall.Errno(-rc) {
		case syscall.EINTR, syscall.EAGAIN:
			continue
		case syscall.EPIPE, suspended:
			if status := s.api.prepare(s.pcm); status < 0 {
				return n, syscall.Errno(-status)
			}
		default:
			return n, syscall.Errno(-rc)
		}
	}
	return len(p), nil
}

func (s *alsaStream) Stats() Stats {
	var frames int64
	if s.pcm == 0 || s.api.delay(s.pcm, &frames) < 0 {
		return Stats{}
	}
	return Stats{Buffered: max(0, int(frames))}
}

func (s *alsaStream) Close() error {
	if s.pcm == 0 {
		return nil
	}
	s.api.drop(s.pcm)
	rc := s.api.close(s.pcm)
	s.pcm = 0
	if rc < 0 {
		return syscall.Errno(-rc)
	}
	return nil
}
