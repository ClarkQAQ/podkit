package audio

import (
	"context"
	"errors"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestALSAHints(t *testing.T) {
	hints := []*byte{new(byte), new(byte), nil}
	freed := 0
	a := alsaAPI{
		hints: func(card int32, iface string, out ***byte) int32 {
			if card != -1 || iface != "pcm" {
				t.Fatal(card, iface)
			}
			*out = &hints[0]
			return 0
		},
		hint: func(id *byte, key string) *byte {
			fields := map[string]string{"NAME": "default", "DESC": "Speaker\n playback", "IOID": "Output"}
			if id == hints[1] {
				fields = map[string]string{"NAME": "mic", "IOID": "Input"}
			}
			if fields[key] == "" {
				return nil
			}
			p, err := unix.BytePtrFromString(fields[key])
			if err != nil {
				t.Fatal(err)
			}
			return p
		},
		free:      func(*byte) { freed++ },
		freeHints: func(**byte) int32 { freed++; return 0 },
	}
	out, err := a.devices(Playback)
	if err != nil || len(out) != 1 || out[0] != (Device{"default", "Speaker playback", true}) {
		t.Fatal(out, err)
	}
	in, err := a.devices(Capture)
	if err != nil || len(in) != 1 || in[0] != (Device{"mic", "mic", false}) || freed != 9 {
		t.Fatal(in, err, freed)
	}
}

func TestALSATransfer(t *testing.T) {
	var calls, starts, waits, recoveries, closes int
	var received []int16
	api := alsaAPI{
		open: func(h *uintptr, id string, direction, mode int32) int32 {
			if id != "default" || direction != 0 || mode != 1 {
				t.Fatal(id, direction, mode)
			}
			*h = 1
			return 0
		},
		configure: func(h uintptr, format, access int32, ch, rate uint32, resample int32, latency uint32) int32 {
			if h != 1 || format != 2 || access != 3 || ch != 2 || rate != 44100 || resample != 1 || latency == 0 {
				t.Fatal("ALSA configuration")
			}
			return 0
		},
		write: func(_ uintptr, b *int16, frames uint64) int64 {
			calls++
			switch calls {
			case 1:
				return -int64(syscall.EAGAIN)
			case 2:
				return -int64(syscall.EPIPE)
			}
			if frames == 0 {
				t.Fatal("zero-length buffer")
			}
			received = append(received, unsafe.Slice(b, 2)...)
			return 1
		},
		wait: func(_ uintptr, timeout int32) int32 {
			if timeout <= 0 {
				t.Fatal("unbounded wait")
			}
			waits++
			return 1
		},
		prepare: func(uintptr) int32 { recoveries++; return 0 },
		state: func(uintptr) int32 {
			if starts == 0 {
				return 2
			}
			return 3
		},
		start: func(uintptr) int32 { starts++; return 0 },
		delay: func(_ uintptr, n *int64) int32 { *n = 3; return 0 },
		drop:  func(uintptr) int32 { return 0 },
		close: func(uintptr) int32 { closes++; return 0 },
	}
	s, err := api.stream(Playback, Config{Format: Format{44100, 2}})
	if err != nil {
		t.Fatal(err)
	}
	want := []int16{-1, 2, -3, 4, -5, 6}
	n, err := s.Write(t.Context(), want)
	if err != nil || n != len(want) || !slices.Equal(received, want) || s.Stats().Buffered != 3 {
		t.Fatal(n, received, err)
	}
	if waits != 1 || starts != 1 || recoveries != 1 {
		t.Fatal(waits, starts, recoveries)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil || closes != 1 {
		t.Fatal(err, closes)
	}
}
func TestALSACaptureCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	api := alsaAPI{
		read: func(_ uintptr, b *int16, n uint64) int64 {
			*b = 12
			return 1
		},
		wait: func(uintptr, int32) int32 { cancel(); return 0 },
	}
	s := &alsaStream{api: &api, pcm: 1, channels: 1}
	b := make([]int16, 3)
	if n, err := s.Read(ctx, b); err != nil || n != 1 || b[0] != 12 {
		t.Fatal(n, b, err)
	}
	api.read = func(uintptr, *int16, uint64) int64 { return -int64(syscall.EAGAIN) }
	if _, err := s.Read(ctx, b); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
