package linux

import (
	"bytes"
	"io"
	"strconv"
	"time"
)

type terminal struct {
	ID         int
	Attr       [36]byte
	Line       []byte
	Cols, Rows uint16
	Foreground int
	slaves     int
}

func (t *task) signalForeground(term *terminal, sig int) {
	for _, p := range t.tasks {
		if p.ID == p.Group && p.pgid() == term.Foreground && !p.Exited {
			p.signalTarget(sig).signal(sig)
		}
	}
}

func (t *task) vhangup() int64 {
	if !t.hasCapability(capSysTTYConfig) {
		return -1
	}
	term := t.Terminal
	if term == nil {
		return 0
	}
	t.signalForeground(term, 1)
	t.signalForeground(term, 18)
	for _, p := range t.tasks {
		for _, f := range p.fds {
			if !f.master && (f.pt == term || f.pt == nil && f.tty && p.Terminal == term) {
				f.hungup = true
				if s := f.input; s != nil {
					s.mu.Lock()
					s.changed()
					s.mu.Unlock()
				}
			}
		}
		if p.Terminal == term {
			p.Terminal = nil
			p.Cmd.PTY = false
		}
	}
	term.Line = nil
	term.Foreground = 0
	return 0
}

func newTerminal(id int, c Command) *terminal {
	t := &terminal{ID: id, Foreground: id, Cols: c.Cols, Rows: c.Rows}
	le.PutUint32(t.Attr[:], 0x500)
	le.PutUint32(t.Attr[4:], 5)
	le.PutUint32(t.Attr[8:], 0xbf)
	le.PutUint32(t.Attr[12:], 0x8a3b)
	copy(t.Attr[17:], []byte{3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22})
	return t
}

// With VMIN=0, a noncanonical read can return zero without EOF.
func (t *task) terminalReadExpired(f *file) bool {
	if !t.Until.IsZero() {
		return t.timeout(0) // Preserve this read's deadline across TCSETS.
	}
	term := t.Terminal
	if f.pt != nil {
		term = f.pt
	}
	const vtime, vmin = 17 + 5, 17 + 6
	if term == nil || f.master || le.Uint32(term.Attr[12:])&2 != 0 || term.Attr[vmin] != 0 {
		return false
	}
	return t.timeout(time.Duration(term.Attr[vtime]) * 100 * time.Millisecond)
}

func (t *task) resize(cols, rows uint16) {
	if cols != 0 {
		t.Cmd.Cols = cols
	}
	if rows != 0 {
		t.Cmd.Rows = rows
	}
	if term := t.Terminal; term != nil {
		term.Rows, term.Cols = t.Cmd.Rows, t.Cmd.Cols
		t.signalForeground(term, 28)
	}
}
func (t *task) connectTerminal() {
	if t.Terminal == nil || t.proc == nil {
		return
	}
	p := t.proc
	in := p.Stdin.(*stream)
	in.onInput = func(b []byte) (int, error) {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.Exited || t.Terminal == nil {
			return 0, io.ErrClosedPipe
		}
		return t.input(t.Terminal, in, p.Stdout.(*stream), b)
	}
}
func (t *task) input(term *terminal, in, echoStream *stream, b []byte) (int, error) {
	a := term.Attr
	local := le.Uint32(a[12:])
	canonical := local&2 != 0
	echo := local&8 != 0

	for i, v := range b {
		if v == 13 && le.Uint32(a[:])&256 != 0 {
			v = 10
		}
		if local&1 != 0 && v != 0 && (v == a[17] || v == a[18] || v == a[27]) {
			sig := 2
			if v == a[18] {
				sig = 3
			} else if v == a[27] {
				sig = 20
			}
			t.signalForeground(term, sig)
			term.Line = nil
			continue
		}
		if canonical {
			switch v {
			case a[19]:
				if n := len(term.Line); n != 0 {
					term.Line = term.Line[:n-1]
					if echo {
						echoStream.write([]byte("\b \b"))
					}
				}
				continue
			case a[20]:
				term.Line = nil
				continue
			case a[21]:
				if len(term.Line) == 0 {
					in.Close()
				} else {
					in.write(term.Line)
					term.Line = nil
				}
				continue
			}
		}
		if echo {
			if v == 10 {
				echoStream.write([]byte("\r\n"))
			} else {
				echoStream.write([]byte{v})
			}
		}
		term.Line = append(term.Line, v)
		if !canonical || v == 10 {
			if _, err := in.write(term.Line); err != nil {
				return i, err
			}
			term.Line = nil
		}
	}
	return len(b), nil
}
func (t *task) writeOutput(f *file, b []byte) (int, error) {
	term := t.Terminal
	if f.pt != nil {
		term = f.pt
		if f.master {
			return t.input(term, f.output, f.input, b)
		}
	}
	if f.tty && term != nil && le.Uint32(term.Attr[4:])&5 == 5 {
		data := bytes.ReplaceAll(b, []byte{10}, []byte{13, 10})
		if _, err := f.output.Write(data); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return f.output.Write(b)
}

func (p *Process) Detach() error {
	k := p.kernel
	k.mu.Lock()
	defer k.mu.Unlock()
	t := k.tasks[int(p.PID)]
	if t == nil || p.SessionID == "" {
		return io.ErrClosedPipe
	}
	t.ctx = k.ctx
	if t.Cmd.DetachTimeout > 0 {
		t.DetachUntil = time.Now().Add(t.Cmd.DetachTimeout)
		notifyReady(k.ready)
	}
	return nil
}
func (p *Process) Close() error {
	if p.SessionID != "" {
		return p.Detach()
	}
	return p.Stdin.Close()
}

func (t *task) openPTY(name string, flags int) int64 {
	f := &file{name: name, flags: flags, tty: true}
	if name == "/dev/ptmx" {
		i := 0
		for t.ptys[i] != nil {
			i++
		}
		if err := t.fs().Mknod("/dev/pts/"+strconv.Itoa(i), 0020620); err != nil {
			return errno(err)
		}
		f.master = true
		f.pt = newTerminal(-i-1, t.Cmd)
		f.input, f.output = newStream(), newStream()
		t.ptys[i] = f
	} else {
		i, err := strconv.Atoi(name[len("/dev/pts/"):])
		m := t.ptys[i]
		if err != nil || m == nil {
			return -2
		}
		f.input, f.output, f.pt = m.output, m.input, m.pt
		if flags&256 == 0 && t.Terminal == nil {
			t.Terminal = f.pt
			t.Cmd.PTY = true
			f.pt.Foreground = t.pgid()
		}
	}
	fd := t.addfd(f, 0, flags&cloexec != 0)
	if fd >= 0 && !f.master {
		f.pt.slaves++
		// A PTY master can outlive the last slave and be used again.
		f.output.mu.Lock()
		f.output.closed = false
		f.output.mu.Unlock()
	}
	return fd
}

func (f *file) closeOutput() {
	if f.pt != nil && !f.master {
		f.pt.slaves--
		if f.pt.slaves > 0 {
			return
		}
	}
	f.output.Close()
}
