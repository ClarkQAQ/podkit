package main

import (
	"context"
	"os"
	"time"

	"github.com/ClarkQAQ/podkit"

	"golang.org/x/term"
)

func prepareTerminal(cmd *podkit.Command) (restore func(), err error) {
	fd := int(os.Stdin.Fd())
	if !cmd.PTY || !term.IsTerminal(fd) {
		return nil, nil
	}
	if cols, rows, err := term.GetSize(fd); err == nil {
		cmd.Cols, cmd.Rows = uint16(cols), uint16(rows)
	}
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	return func() { term.Restore(fd, state) }, nil
}

func watchResize(ctx context.Context, cols, rows uint16, resize func(uint16, uint16) error) {
	fd := int(os.Stdin.Fd())
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w, h, err := term.GetSize(fd)
			if err != nil || w == int(cols) && h == int(rows) {
				continue
			}
			cols, rows = uint16(w), uint16(h)
			if resize(cols, rows) != nil {
				return
			}
		}
	}
}
