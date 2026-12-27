package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ClarkQAQ/podkit/storage"

	"golang.org/x/term"
)

const workerEnv = "_PODKIT_WORKER"

var (
	workerPrefix []string // The CLI test binary uses a subcommand to enter main.
	parentAck    = make(chan error, 1)
)

func isWorker() bool { return os.Getenv(workerEnv) != "" }

func readWorkerSettings(r *bufio.Reader) (launchConfig, error) {
	// Consume the whole line, including the delimiter, before reading the ACK.
	data, err := r.ReadBytes('\n')
	var cfg launchConfig
	if err == nil {
		err = json.Unmarshal(data, &cfg)
	}
	return cfg, err
}

func progressTTY() bool {
	if isWorker() {
		return os.Getenv(workerEnv) == "tty"
	}
	return term.IsTerminal(int(os.Stderr.Fd()))
}

// Until the parent acknowledges readiness, losing its pipe cancels the
// pull or VM startup even if the parent was killed without handling signals.
func watchParent(ctx context.Context, cancel context.CancelFunc, input io.Reader) {
	if !isWorker() {
		return
	}
	go func() {
		var ack [1]byte
		_, err := io.ReadFull(input, ack[:])
		os.Stdin.Close()
		if err == nil && ack[0] != 1 {
			err = errors.New("invalid worker acknowledgement")
		}
		if err != nil && ctx.Err() == nil {
			cancel()
		}
		parentAck <- err
	}()
}

func workerReady(name string) error {
	// Finish the startup stream explicitly instead of relying on every
	// inherited copy of the stderr handle being closed.
	if _, err := os.Stderr.Write([]byte{0}); err != nil {
		return err
	}
	os.Stderr.Close()
	if err := json.NewEncoder(os.Stdout).Encode(name); err != nil {
		return err
	}
	os.Stdout.Close()
	return <-parentAck
}

func relayDiagnostics(r io.Reader) error {
	var buf [4096]byte
	for {
		n, err := r.Read(buf[:])
		line, _, done := bytes.Cut(buf[:n], []byte{0})
		if _, e := os.Stderr.Write(line); e != nil {
			return e
		}
		if done || err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func detach(action string, args []string) (int, error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return spawnWorker(ctx, action, args, nil, true)
}

// startDetached uses the same worker and readiness handshake as run -d.
// Pass the service's launch settings through the input pipe before the ACK.
func startDetached(ctx context.Context, home storage.Home, name, ref, platform string, cfg launchConfig) error {
	args := []string{"--home", string(home), "-d", "--pull", "never"}
	if platform != "" {
		args = append(args, "--platform", platform)
	}
	action := "start"
	if ref == "" {
		args = append(args, name)
		cfg = launchConfig{StorageSizes: cfg.StorageSizes}
	} else {
		action = "run"
		cfg.Detached = true
		args = append(args, "--name", name, ref)
	}
	code, err := spawnWorker(ctx, action, args, &cfg, false)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("starting %s: worker exited with status %d", name, code)
	}
	return nil
}

func spawnWorker(ctx context.Context, action string, args []string, settings *launchConfig, printName bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	exe, err := os.Executable()
	if err != nil {
		return 1, err
	}
	in, ack, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer in.Close()
	defer ack.Close()
	ready, out, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer ready.Close()
	defer out.Close()
	diagnostics, stderr, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer diagnostics.Close()
	defer stderr.Close()

	mode := "plain"
	if settings != nil {
		mode = "compose"
	} else if progressTTY() {
		mode = "tty"
	}
	argv := append([]string{exe}, workerPrefix...)
	argv = append(argv, action)
	child, err := os.StartProcess(exe, append(argv, args...), &os.ProcAttr{
		Env:   append(os.Environ(), workerEnv+"="+mode),
		Files: []*os.File{in, out, stderr},
		Sys:   detachedProcess(),
	})
	if err != nil {
		return 1, err
	}
	in.Close()
	out.Close()
	stderr.Close()
	stop := context.AfterFunc(ctx, func() { ack.Close() })
	defer stop()

	if settings != nil {
		if err := json.NewEncoder(ack).Encode(settings); err != nil {
			ack.Close()
			diagnostics.Close()
			child.Wait()
			return 1, err
		}
	}
	// Keep progress and diagnostics on stderr. Only the worker can write a
	// readiness record on stdout, after publishing its session and ports.
	copyErr := relayDiagnostics(diagnostics)
	diagnostics.Close()
	var name string
	err = json.NewDecoder(ready).Decode(&name)
	if err == nil && copyErr == nil && ctx.Err() == nil {
		_, err = ack.Write([]byte{1})
		if err == nil {
			child.Release()
			if printName {
				fmt.Println(name)
			}
			return 0, nil
		}
	}
	ack.Close()
	state, waitErr := child.Wait()
	if ctx.Err() != nil {
		return 130, nil
	}
	if waitErr != nil || copyErr != nil {
		return 1, errors.Join(waitErr, copyErr)
	}
	if code := state.ExitCode(); code > 0 {
		return code, nil // The child already printed the error.
	}
	return 1, fmt.Errorf("container failed to start (%s): %w", state, err)
}
