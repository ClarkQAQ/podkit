package linux

import (
	"context"
	"io"
	"sort"
	"time"
)

type Session struct {
	ID         string
	PID        uint32
	Rows, Cols uint16
}

func (k *Kernel) Sessions() []Session {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []Session
	for _, t := range k.tasks {
		if !t.Exited && t.Cmd.DetachID != "" && t.proc != nil {
			out = append(out, Session{t.Cmd.DetachID, t.proc.PID, t.Cmd.Rows, t.Cmd.Cols})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}
func (k *Kernel) Attach(ctx context.Context, id string, cols, rows uint16, replay bool) (*Process, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, t := range k.tasks {
		if id == "" || t.Cmd.DetachID != id || t.Exited || t.proc == nil {
			continue
		}
		t.DetachUntil = time.Time{}
		t.resize(cols, rows)
		if !replay {
			t.proc.Output()
		}
		return t.proc, nil
	}
	return nil, io.ErrClosedPipe
}
func (s *stream) drain() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buf.Bytes()
	s.buf.Next(len(b))
	return append([]byte(nil), b...)
}
func (p *Process) Output() ([]byte, []byte) {
	return p.Stdout.(*stream).drain(), p.Stderr.(*stream).drain()
}
