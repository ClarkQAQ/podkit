package main

import (
	"context"
	"encoding/gob"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func envFlag(env map[string]string) func(string) error {
	return func(s string) error {
		key, value, ok := strings.Cut(s, "=")
		if !ok || key == "" {
			return errors.New("expected KEY=VALUE")
		}
		env[key] = value
		return nil
	}
}

func execCommand(args []string) (int, error) {
	fs := flag.NewFlagSet("podkit exec", flag.ContinueOnError)
	const usage = "podkit exec [flags] NAME PROGRAM [ARG...]"
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	home := fs.String("home", "", "base directory for containers")
	var interactive, both bool
	cmd := podkit.Command{Env: map[string]string{}}
	fs.BoolVar(&interactive, "i", false, "forward standard input")
	fs.BoolVar(&interactive, "interactive", false, "same as -i")
	fs.BoolVar(&cmd.PTY, "t", false, "allocate a guest terminal")
	fs.BoolVar(&cmd.PTY, "tty", false, "same as -t")
	fs.BoolVar(&both, "it", false, "same as -i -t")
	fs.BoolVar(&both, "ti", false, "same as -i -t")
	fs.StringVar(&cmd.User, "u", "", "guest user or UID, optionally followed by :GROUP")
	fs.StringVar(&cmd.User, "user", "", "same as -u")
	fs.StringVar(&cmd.Dir, "w", "", "guest working directory")
	fs.StringVar(&cmd.Dir, "workdir", "", "same as -w")
	env := envFlag(cmd.Env)
	fs.Func("e", "set KEY=VALUE (repeatable)", env)
	fs.Func("env", "same as -e", env)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if fs.NArg() < 2 {
		return 2, errors.New(usage)
	}
	if both {
		interactive, cmd.PTY = true, true
	}
	cmd.Path, cmd.Args = fs.Arg(1), fs.Args()[2:]
	c, err := oci.InspectContainer(storage.Home(*home), fs.Arg(0))
	if err != nil {
		return 1, err
	}
	if !c.Running {
		return 1, fmt.Errorf("container %q is not running", c.Name)
	}
	s, err := activeSession(c)
	if err != nil {
		return 1, err
	}
	conn, err := dialSession(s)
	if err != nil {
		return 1, fmt.Errorf("container %q: %w", c.Name, err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupts)
	var restore func()
	if interactive {
		restore, err = prepareTerminal(&cmd)
		if err != nil {
			return 1, err
		}
		if restore != nil {
			defer restore()
		}
	}
	enc := gob.NewEncoder(conn)
	if err := enc.Encode(cmd); err != nil {
		return 1, err
	}
	if restore != nil {
		go watchResize(ctx, cmd.Cols, cmd.Rows, func(cols, rows uint16) error {
			return enc.Encode(execFrame{Cols: cols, Rows: rows})
		})
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-interrupts:
				name := "INT"
				if sig == syscall.SIGTERM {
					name = "TERM"
				}
				if enc.Encode(execFrame{Signal: name}) != nil {
					return
				}
			}
		}
	}()
	go func() {
		if interactive {
			io.Copy(execWriter{enc: enc}, os.Stdin)
		}
		enc.Encode(execFrame{}) // stdin EOF leaves the output and control channels open.
	}()
	return readExec(conn, os.Stdout, os.Stderr)
}

// The client sends a Command followed by input, resize and signal frames.
// In the reverse direction a frame without data reports the final exit.
type execFrame struct {
	Data       []byte
	Stderr     bool
	Cols, Rows uint16
	Signal     string
	Code       int
	Error      string
}

type execWriter struct {
	enc    *gob.Encoder
	stderr bool
}

func (w execWriter) Write(data []byte) (int, error) {
	if len(data) > 0 {
		if err := w.enc.Encode(execFrame{Data: data, Stderr: w.stderr}); err != nil {
			return 0, err
		}
	}
	return len(data), nil
}

func readExec(conn net.Conn, stdout, stderr io.Writer) (int, error) {
	dec := gob.NewDecoder(conn)
	for {
		var f execFrame
		if err := dec.Decode(&f); err != nil {
			return 1, fmt.Errorf("exec session closed: %w", err)
		}
		if len(f.Data) == 0 {
			if f.Error != "" {
				return f.Code, errors.New(f.Error)
			}
			return f.Code, nil
		}
		out := stdout
		if f.Stderr {
			out = stderr
		}
		if _, err := out.Write(f.Data); err != nil {
			return 1, err
		}
	}
}

func serveExec(ctx context.Context, conn net.Conn, vm *podkit.VM, base podkit.Command) {
	dec, enc := gob.NewDecoder(conn), gob.NewEncoder(conn)
	var cmd podkit.Command
	if err := dec.Decode(&cmd); err != nil {
		return
	}
	if cmd.User == "" {
		cmd.User = base.User
	}
	if cmd.Dir == "" {
		cmd.Dir = base.Dir
	}
	env := make(map[string]string, len(base.Env)+len(cmd.Env))
	maps.Copy(env, base.Env)
	maps.Copy(env, cmd.Env)
	cmd.Env = env
	cmd.Capabilities = base.Capabilities
	cmd.EnableUserSwitch()
	cmd.MergeStderr = cmd.PTY
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p, err := vm.Spawn(ctx, cmd)
	if err != nil {
		code := 126
		if errors.Is(err, os.ErrNotExist) {
			code = 127
		}
		enc.Encode(execFrame{Code: code, Error: err.Error()})
		return
	}
	go func() {
		defer cancel() // A disconnected client owns only this exec process.
		for {
			var f execFrame
			if dec.Decode(&f) != nil {
				return
			}
			switch {
			case len(f.Data) > 0:
				p.Stdin.Write(f.Data)
			case f.Cols != 0 || f.Rows != 0:
				p.Resize(f.Cols, f.Rows)
			case f.Signal != "":
				p.Signal(f.Signal)
			default:
				p.Stdin.Close()
			}
		}
	}()

	var output sync.WaitGroup
	streams := []io.Reader{p.Stdout, p.Stderr}
	for i, stream := range streams {
		output.Go(func() {
			if _, err := io.Copy(execWriter{enc, i == 1}, stream); err != nil {
				cancel()
			}
		})
	}
	end, err := p.Wait()
	// A background child may still hold the stream. Closing it lets the
	// readers drain queued bytes without waiting for the child to exit.
	for _, stream := range streams {
		if c, ok := stream.(io.Closer); ok {
			c.Close()
		}
	}
	output.Wait()
	status := execFrame{Code: end.ExitCode}
	if err != nil && !errors.Is(err, context.Canceled) {
		status.Error = err.Error()
	}
	enc.Encode(status)
}
