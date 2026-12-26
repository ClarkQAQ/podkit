package audio

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
)

// WAVEHDR is shared with WinMM until the header is unprepared.
type waveHeader struct {
	data             *int16
	length, recorded uint32
	user             uintptr
	flags, loops     uint32
	next, reserved   uintptr
}

const waveDone = 1 // WHDR_DONE

type waveBlock struct {
	header  *waveHeader
	samples []int16
	queued  bool
}

func (b *waveBlock) pending() bool {
	return b.queued && atomic.LoadUint32(&b.header.flags)&waveDone == 0
}

type waveQueue struct {
	blocks                  [4]waveBlock
	channels, index, offset int
	wait                    func() error
	submit                  func(*waveHeader) error
}

func (q *waveQueue) allocate(rate, channels int) {
	q.channels = channels
	for i := range q.blocks {
		b := &q.blocks[i]
		b.samples = make([]int16, (rate/100)*channels)
		b.header = &waveHeader{data: &b.samples[0], length: uint32(len(b.samples) * 2)}
	}
}

func (q *waveQueue) next(ctx context.Context) (*waveBlock, error) {
	b := &q.blocks[q.index]
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !b.pending() {
			return b, nil
		}
		if err := q.wait(); err != nil {
			return nil, err
		}
	}
}

func (q *waveQueue) queue(b *waveBlock) error {
	b.header.flags &^= waveDone
	b.header.recorded = 0
	b.queued = false
	if err := q.submit(b.header); err != nil {
		return err
	}
	b.queued = true
	q.index = (q.index + 1) % len(q.blocks)
	q.offset = 0
	return nil
}

func (q *waveQueue) buffered() int {
	var samples int
	for i := range q.blocks {
		b := &q.blocks[i]
		if b.pending() {
			samples += int(b.header.length) / 2
		}
	}
	return samples / q.channels
}

func (q *waveQueue) Write(ctx context.Context, src []int16) (int, error) {
	if q.submit == nil {
		return 0, io.ErrClosedPipe
	}
	if len(src)%q.channels != 0 {
		return 0, errors.New("partial PCM frame")
	}
	written := 0
	for written < len(src) {
		b, err := q.next(ctx)
		if err != nil {
			return written, err
		}
		n := copy(b.samples, src[written:])
		b.header.length = uint32(n * 2)
		if err := q.queue(b); err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

func (q *waveQueue) Read(ctx context.Context, dst []int16) (int, error) {
	if q.submit == nil {
		return 0, io.ErrClosedPipe
	}
	if len(dst) == 0 {
		return 0, nil
	}
	dst = dst[:len(dst)/q.channels*q.channels]
	if len(dst) == 0 {
		return 0, io.ErrShortBuffer
	}
	for {
		b, err := q.next(ctx)
		if err != nil {
			return 0, err
		}
		count := int(b.header.recorded) / 2
		if count > len(b.samples) || count < q.offset || count%q.channels != 0 || b.header.recorded%2 != 0 {
			return 0, errors.New("invalid WinMM capture size")
		}
		n := copy(dst, b.samples[q.offset:count])
		q.offset += n
		if q.offset == count {
			if err := q.queue(b); err != nil {
				return n, err
			}
		}
		if n != 0 {
			return n, nil
		}
	}
}
