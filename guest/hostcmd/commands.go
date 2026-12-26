// Package hostcmd makes Go functions executable by name in the guest.
package hostcmd

import (
	"context"
	"io"
)

type Invocation struct {
	Name           string
	Args           []string
	Env            map[string]string
	Dir            string
	PID, UID, GID  uint32
	Rows, Cols     uint16
	TTY            [3]bool
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}
type Handler func(context.Context, Invocation) (uint8, error)
