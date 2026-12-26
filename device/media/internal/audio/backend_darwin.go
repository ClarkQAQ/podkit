package audio

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"structs"
	"sync"
	"sync/atomic"
	"unsafe"
)

type streamDescription struct {
	_                          structs.HostLayout
	Rate                       float64
	Format, Flags              uint32
	PacketBytes, PacketFrames  uint32
	FrameBytes, Channels, Bits uint32
	Reserved                   uint32
}

// Prefix of AudioQueueBuffer. AudioToolbox owns the buffer and its PCM data.
type queueBuffer struct {
	_        structs.HostLayout
	Capacity uint32
	Data     *int16
	Size     uint32
}

type audioQueue struct {
	api      *audioAPI
	handle   uintptr
	ready    chan *queueBuffer
	pending  atomic.Int64
	channels int
	started  bool
	input    bool
	current  *queueBuffer
	offset   int
}

// One callback per direction serves all queues. No Go pointers are retained by
// the system. Each native buffer can be returned only once per enqueue.
var activeQueues sync.Map

func outputDone(_ uintptr, handle uintptr, b *queueBuffer) {
	if value, ok := activeQueues.Load(handle); ok {
		q := value.(*audioQueue)
		q.pending.Add(-int64(b.Size / 2))
		q.ready <- b
	}
}

func inputDone(_ uintptr, handle uintptr, b *queueBuffer, _ uintptr, _ uint32, _ uintptr) {
	if value, ok := activeQueues.Load(handle); ok {
		value.(*audioQueue).ready <- b
	}
}

func audioError(op string, status int32) error {
	if status == 0 {
		return nil
	}
	return fmt.Errorf("%s: OSStatus %d", op, status)
}

func openOutput(cfg Config) (Output, error) {
	api, err := loadAudio()
	if err != nil {
		return nil, err
	}
	q, err := api.open(cfg, false)
	if err != nil {
		return nil, err
	}
	return q, nil
}

func openInput(ctx context.Context, cfg Config) (Input, error) {
	if err := microphoneAccess(ctx); err != nil {
		return nil, err
	}
	api, err := loadAudio()
	if err != nil {
		return nil, err
	}
	q, err := api.open(cfg, true)
	if err != nil {
		return nil, err
	}
	return q, nil
}

func (a *audioAPI) open(cfg Config, input bool) (*audioQueue, error) {
	uid, err := hex.DecodeString(cfg.DeviceID)
	if err != nil || bytes.IndexByte(uid, 0) >= 0 {
		return nil, errors.New("invalid Core Audio device UID")
	}
	channels := uint32(cfg.Format.Channels)
	desc := streamDescription{
		Rate: float64(cfg.Format.SampleRate), Format: 0x6c70636d, Flags: 4 | 8, // signed packed lpcm
		PacketBytes: channels * 2, PacketFrames: 1, FrameBytes: channels * 2, Channels: channels, Bits: 16,
	}
	q := &audioQueue{api: a, channels: int(channels), input: input, ready: make(chan *queueBuffer, 4)}
	create, callback := a.newOutput, a.outputCallback
	if input {
		create, callback = a.newInput, a.inputCallback
	}
	if status := create(&desc, callback, 0, 0, 0, 0, &q.handle); status != 0 {
		return nil, audioError("create audio queue", status)
	}
	activeQueues.Store(q.handle, q)
	if err := q.prepare(string(uid), uint32(cfg.Format.SampleRate/100)*desc.FrameBytes); err != nil {
		q.Close()
		return nil, err
	}
	return q, nil
}

func (q *audioQueue) prepare(uid string, size uint32) error {
	if uid != "" {
		ref := q.api.stringCreate(0, uid, cfUTF8)
		if ref == 0 {
			return errors.New("invalid Core Audio UID string")
		}
		defer q.api.release(ref)
		if code := q.api.setProperty(q.handle, 0x61716364, &ref, uint32(unsafe.Sizeof(ref))); code != 0 { // aqcd
			return audioError("select audio device", code)
		}
	}
	for range cap(q.ready) {
		var b *queueBuffer
		if status := q.api.allocate(q.handle, size, &b); status != 0 {
			return audioError("allocate audio buffer", status)
		}
		if q.input {
			if err := q.enqueue(b); err != nil {
				return err
			}
		} else {
			q.ready <- b
		}
	}
	if q.input {
		return q.start()
	}
	return nil
}

func (q *audioQueue) start() error {
	if status := q.api.start(q.handle, 0); status != 0 {
		return audioError("start audio queue", status)
	}
	q.started = true
	return nil
}

func (q *audioQueue) enqueue(b *queueBuffer) error {
	return audioError("enqueue audio buffer", q.api.enqueue(q.handle, b, 0, 0))
}

func (q *audioQueue) next(ctx context.Context) (*queueBuffer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case b := <-q.ready:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (q *audioQueue) Write(ctx context.Context, samples []int16) (int, error) {
	if q.handle == 0 {
		return 0, io.ErrClosedPipe
	}
	if len(samples)%q.channels != 0 {
		return 0, errors.New("partial audio frame")
	}
	n := 0
	for n < len(samples) {
		b, err := q.next(ctx)
		if err != nil {
			return n, err
		}
		count := copy(unsafe.Slice(b.Data, b.Capacity/2), samples[n:])
		b.Size = uint32(count * 2)
		q.pending.Add(int64(count))
		if err := q.enqueue(b); err != nil {
			q.pending.Add(-int64(count))
			q.ready <- b
			return n, err
		}
		if !q.started {
			if err := q.start(); err != nil {
				return n, err
			}
		}
		n += count
	}
	return n, nil
}

func (q *audioQueue) Read(ctx context.Context, samples []int16) (int, error) {
	if q.handle == 0 {
		return 0, io.ErrClosedPipe
	}
	if len(samples)%q.channels != 0 {
		return 0, errors.New("partial audio frame")
	}
	if len(samples) == 0 || ctx.Err() != nil {
		return 0, ctx.Err()
	}
	for {
		if q.current == nil {
			b, err := q.next(ctx)
			if err != nil {
				return 0, err
			}
			q.current = b
		}
		b := q.current
		if b.Size > b.Capacity || int(b.Size)%(2*q.channels) != 0 {
			return 0, errors.New("invalid audio input buffer")
		}
		data := unsafe.Slice(b.Data, b.Size/2)
		n := copy(samples, data[q.offset:])
		q.offset += n
		if q.offset == len(data) {
			q.current, q.offset = nil, 0
			b.Size = 0
			if err := q.enqueue(b); err != nil {
				return n, err
			}
		}
		if n > 0 {
			return n, nil
		}
	}
}

func (q *audioQueue) Stats() Stats {
	return Stats{Buffered: int(q.pending.Load()) / q.channels}
}

func (q *audioQueue) Close() error {
	if q.handle == 0 {
		return nil
	}
	activeQueues.Delete(q.handle)
	status := q.api.dispose(q.handle, q.input || !q.started || q.pending.Load() != 0)
	q.handle = 0
	q.pending.Store(0)
	return audioError("dispose audio queue", status)
}
