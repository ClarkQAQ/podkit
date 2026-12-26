package audio

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

var winmm = windows.NewLazySystemDLL("winmm.dll")

type waveAPI struct {
	count, caps, open, prepare, submit, reset, unprepare, close *windows.LazyProc
}

func waveFunctions(kind Kind) waveAPI {
	prefix, submit := "waveOut", "waveOutWrite"
	if kind == Capture {
		prefix, submit = "waveIn", "waveInAddBuffer"
	}
	proc := func(suffix string) *windows.LazyProc { return winmm.NewProc(prefix + suffix) }
	return waveAPI{
		count: proc("GetNumDevs"), caps: proc("GetDevCapsW"), open: proc("Open"),
		prepare: proc("PrepareHeader"), submit: winmm.NewProc(submit),
		reset: proc("Reset"), unprepare: proc("UnprepareHeader"), close: proc("Close"),
	}
}

//go:uintptrescapes
func waveCall(proc *windows.LazyProc, args ...uintptr) error {
	if err := proc.Find(); err != nil {
		return err
	}
	status, _, _ := proc.Call(args...)
	if status != 0 {
		return fmt.Errorf("%s: MMRESULT %d", proc.Name, status)
	}
	return nil
}

func devices(kind Kind) ([]Device, error) {
	api := waveFunctions(kind)
	if err := api.count.Find(); err != nil {
		return nil, err
	}
	count, _, _ := api.count.Call()
	if count == 0 {
		return nil, nil
	}
	list := []Device{{ID: "default", Name: "Windows default", Default: true}}
	for i := range count {
		var caps struct {
			manufacturer, product uint16
			version               uint32
			name                  [32]uint16
			formats               uint32
			channels, reserved    uint16
			support               uint32
		}
		n := unsafe.Sizeof(caps)
		if kind == Capture {
			n = unsafe.Offsetof(caps.support)
		}
		if err := waveCall(api.caps, i, uintptr(unsafe.Pointer(&caps)), n); err != nil {
			return list, err
		}
		list = append(list, Device{ID: strconv.Itoa(int(i)), Name: windows.UTF16ToString(caps.name[:])})
	}
	return list, nil
}

type waveStream struct {
	waveQueue
	api      waveAPI
	handle   uintptr
	event    windows.Handle
	pins     runtime.Pinner
	prepared int
}

func openOutput(cfg Config) (Output, error) {
	s, err := openWave(cfg, Playback)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func openInput(ctx context.Context, cfg Config) (Input, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := openWave(cfg, Capture)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func openWave(cfg Config, kind Kind) (*waveStream, error) {
	const mapper = 0xffffffff
	const callbackEvent = 0x50000
	id := uintptr(mapper)
	if cfg.DeviceID != "" && cfg.DeviceID != "default" {
		n, err := strconv.ParseUint(cfg.DeviceID, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid WinMM device: %w", err)
		}
		id = uintptr(n)
	}
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return nil, err
	}
	s := &waveStream{api: waveFunctions(kind), event: event}
	f := cfg.Format
	format := struct {
		tag, channels           uint16
		rate, bytesPerSecond    uint32
		blockAlign, bits, extra uint16
	}{1, uint16(f.Channels), uint32(f.SampleRate), uint32(f.SampleRate * f.Channels * 2), uint16(f.Channels * 2), 16, 0}
	if err := waveCall(s.api.open, uintptr(unsafe.Pointer(&s.handle)), id, uintptr(unsafe.Pointer(&format)), uintptr(event), 0, callbackEvent); err != nil {
		windows.CloseHandle(event)
		return nil, err
	}
	s.allocate(f.SampleRate, f.Channels)
	s.submit = func(h *waveHeader) error { return s.headerCall(s.api.submit, h) }
	s.wait = func() error {
		_, err := windows.WaitForSingleObject(event, 10)
		return err
	}
	for i := range s.blocks {
		b := &s.blocks[i]
		s.pins.Pin(b.header)
		s.pins.Pin(b.header.data)
		if err := s.headerCall(s.api.prepare, b.header); err != nil {
			return nil, errors.Join(err, s.Close())
		}
		s.prepared++
		if kind == Capture {
			if err := s.queue(b); err != nil {
				return nil, errors.Join(err, s.Close())
			}
		}
	}
	if kind == Capture {
		if err := waveCall(winmm.NewProc("waveInStart"), s.handle); err != nil {
			return nil, errors.Join(err, s.Close())
		}
	}
	return s, nil
}

func (s *waveStream) headerCall(proc *windows.LazyProc, h *waveHeader) error {
	return waveCall(proc, s.handle, uintptr(unsafe.Pointer(h)), unsafe.Sizeof(*h))
}

func (s *waveStream) Stats() Stats { return Stats{Buffered: s.buffered()} }

func (s *waveStream) Close() error {
	if s.event == 0 {
		return nil
	}
	err := waveCall(s.api.reset, s.handle)
	for i := 0; i < s.prepared; i++ {
		b := &s.blocks[i]
		err = errors.Join(err, s.headerCall(s.api.unprepare, b.header))
		b.queued = false
	}
	err = errors.Join(err, waveCall(s.api.close, s.handle), windows.CloseHandle(s.event))
	s.pins.Unpin()
	s.event, s.handle, s.submit = 0, 0, nil
	return err
}
