// Package audio exchanges interleaved signed 16-bit PCM with native host APIs.
// Each stream is owned by one goroutine. Read and Write count samples, while
// Buffered reports frames (one sample per channel).
package audio

import (
	"context"
	"errors"
	"strings"
)

type Kind int

const (
	Playback Kind = iota
	Capture
)

type Device struct {
	ID, Name string
	Default  bool
}

type Format struct {
	SampleRate, Channels int
}

type Config struct {
	DeviceID string
	Format   Format
}

type Stats struct {
	Buffered int
}

type Output interface {
	Write(context.Context, []int16) (int, error)
	Stats() Stats
	Close() error
}

type Input interface {
	Read(context.Context, []int16) (int, error)
	Close() error
}

func Devices(kind Kind) ([]Device, error) {
	if kind != Playback && kind != Capture {
		return nil, errors.New("invalid audio direction")
	}
	return devices(kind)
}

func (cfg Config) validate() error {
	if strings.IndexByte(cfg.DeviceID, 0) >= 0 {
		return errors.New("invalid audio device ID")
	}
	f := cfg.Format
	if f.Channels < 1 || f.Channels > 2 || f.SampleRate < 8000 || f.SampleRate > 48000 {
		return errors.New("unsupported audio format")
	}
	return nil
}

func OpenOutput(cfg Config) (Output, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return openOutput(cfg)
}

func OpenInput(ctx context.Context, cfg Config) (Input, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return openInput(ctx, cfg)
}
