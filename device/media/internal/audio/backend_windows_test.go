package audio

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"unsafe"
)

func TestWavePlayback(t *testing.T) {
	var q waveQueue
	q.allocate(8000, 2)
	if unsafe.Sizeof(waveHeader{}) != 48 || unsafe.Offsetof(waveHeader{}.flags) != 24 {
		t.Fatal("incorrect WAVEHDR layout")
	}
	var lengths []uint32
	q.submit = func(h *waveHeader) error {
		if h.flags&waveDone != 0 {
			t.Fatal("reused completed header")
		}
		lengths = append(lengths, h.length)
		return nil
	}
	waits := 0
	q.wait = func() error {
		waits++
		q.blocks[0].header.flags |= waveDone
		return nil
	}
	b := make([]int16, 642)
	b[640] = 100
	if n, err := q.Write(t.Context(), b); err != nil || n != len(b) {
		t.Fatalf("write %d %v", n, err)
	}
	clear(b)
	if q.blocks[0].samples[0] != 100 || waits != 1 || !slices.Equal(lengths, []uint32{320, 320, 320, 320, 4}) {
		t.Fatalf("submissions %d %v", waits, lengths)
	}
	if got := q.buffered(); got != 241 {
		t.Fatalf("buffered %d frames", got)
	}
	for _, b := range q.blocks {
		b.header.flags |= waveDone
	}
	if q.buffered() != 0 {
		t.Fatal("playback did not drain")
	}
	q.submit = nil
	if _, err := q.Write(t.Context(), b); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("closed output", err)
	}
}

func TestWaveCapture(t *testing.T) {
	var q waveQueue
	q.allocate(48000, 2)
	posted := 0
	q.submit = func(h *waveHeader) error { posted++; return nil }
	for i := range q.blocks {
		if err := q.queue(&q.blocks[i]); err != nil {
			t.Fatal(err)
		}
	}
	q.wait = func() error {
		b := &q.blocks[q.index]
		copy(b.samples, []int16{-1, 2, -3, 4})
		b.header.recorded = 8
		b.header.flags |= waveDone
		return nil
	}
	var dst [2]int16
	if n, err := q.Read(t.Context(), dst[:]); err != nil || n != 2 || dst != [2]int16{-1, 2} || posted != 4 {
		t.Fatalf("first %d %v %v", n, dst, err)
	}
	if n, err := q.Read(t.Context(), dst[:]); err != nil || n != 2 || dst != [2]int16{-3, 4} || posted != 5 || q.index != 1 {
		t.Fatalf("second %d %v %v", n, dst, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	q.wait = func() error { cancel(); return nil }
	if n, err := q.Read(ctx, dst[:]); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("capture cancellation %d %v", n, err)
	}
}

func TestWaveWriteCancellation(t *testing.T) {
	var q waveQueue
	q.allocate(8000, 1)
	ctx, cancel := context.WithCancel(t.Context())
	q.submit = func(*waveHeader) error { return nil }
	q.wait = func() error { cancel(); return nil }
	if n, err := q.Write(ctx, make([]int16, 321)); n != 320 || !errors.Is(err, context.Canceled) {
		t.Fatalf("partial write %d %v", n, err)
	}
}
