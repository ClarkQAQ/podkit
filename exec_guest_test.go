package podkit_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
)

func TestConcurrentExecTerminals(t *testing.T) {
	vm := open(t, podkit.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	main, err := vm.Spawn(ctx, podkit.Command{Path: "sh", Args: []string{"-ec", "read line; cat /tmp/exec-*; echo \"$line\""}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			id := fmt.Sprint(i)
			p, err := vm.Spawn(ctx, podkit.Command{
				Path: "sh", PTY: true, Dir: "/tmp", Env: map[string]string{"ID": id},
				Args: []string{"-ec", `printf '>'; read line; stty size; echo "$line" >exec-$ID; echo "$ID" >&2; exit 7`},
			})
			if err != nil {
				t.Error(err)
				return
			}
			var prompt [1]byte
			if _, err := io.ReadFull(p.Stdout, prompt[:]); err != nil || prompt[0] != '>' {
				t.Errorf("terminal %d prompt %q: %v", p.PID, prompt, err)
				return
			}
			if err := p.Resize(uint16(80+i), 25); err != nil {
				t.Error(err)
				return
			}
			if _, err := io.WriteString(p.Stdin, "exec-"+id+"\r"); err != nil {
				t.Error(err)
				return
			}
			exit, err := p.Wait()
			out, diag := p.Output()
			want := fmt.Sprintf("exec-%d\r\n25 %d\r\n", i, 80+i)
			if err != nil || exit.ExitCode != 7 || string(out) != want || string(diag) != id+"\r\n" {
				t.Errorf("terminal %d: %v, %v, stdout=%q stderr=%q", p.PID, exit, err, out, diag)
			}
		})
	}
	wg.Wait()
	if _, err := io.WriteString(main.Stdin, "main\n"); err != nil {
		t.Fatal(err)
	}
	exit, err := main.Wait()
	out, diag := main.Output()
	if err != nil || exit.ExitCode != 0 || string(out) != "exec-0\nexec-1\nexec-2\nexec-3\nmain\n" {
		t.Fatalf("main: %v, %v, stdout=%q stderr=%q", exit, err, out, diag)
	}
}

func TestExecCancellation(t *testing.T) {
	vm := open(t, podkit.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	main, err := vm.Spawn(ctx, podkit.Command{Path: "cat"})
	if err != nil {
		t.Fatal(err)
	}
	child, disconnect := context.WithCancel(ctx)
	defer disconnect()
	p, err := vm.Spawn(child, podkit.Command{Path: "sh", PTY: true, Args: []string{"-c", "sleep 60 & printf '>'; wait"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(p.Stdout, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	disconnect()
	if exit, err := p.Wait(); !errors.Is(err, context.Canceled) || exit.Signal != 9 {
		t.Fatalf("canceled exec: %v, %v", exit, err)
	}
	if _, err := io.Copy(io.Discard, p.Stdout); err != nil {
		t.Fatal(err)
	}
	left := shell(t, vm, `set -- /proc/[0-9]*; echo "$#"`)
	if string(left.Stdout) != "2\n" {
		t.Fatalf("expected only the main and probing shell: %+v", left)
	}
	if _, err := io.WriteString(main.Stdin, "ok"); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(main.Stdout, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatalf("main after disconnect: %q, %v", b, err)
	}
	next, err := vm.Spawn(ctx, podkit.Command{Path: "sh", PTY: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*podkit.Process{main, next} {
		if exit, err := p.Wait(); !errors.Is(err, context.Canceled) || exit.Signal != 9 {
			t.Fatalf("close pid %d: %v, %v", p.PID, exit, err)
		}
	}
}

func TestMergedTerminalOutput(t *testing.T) {
	vm := open(t, podkit.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, err := vm.Spawn(ctx, podkit.Command{
		Path: "sh", PTY: true, MergeStderr: true,
		Args: []string{"-ec", `printf '> ' >&2; read line; echo "$line"; exec 1>&-; printf '> ' >&2`},
	})
	if err != nil {
		t.Fatal(err)
	}
	var prompt [2]byte
	if _, err := io.ReadFull(p.Stdout, prompt[:]); err != nil || string(prompt[:]) != "> " {
		t.Fatalf("prompt %q: %v", prompt, err)
	}
	if _, err := io.WriteString(p.Stdin, "test\r"); err != nil {
		t.Fatal(err)
	}
	exit, err := p.Wait()
	out, diag := p.Output()
	if err != nil || exit.ExitCode != 0 || string(out) != "test\r\ntest\r\n> " || len(diag) != 0 {
		t.Fatalf("merged terminal: %v, %v, stdout=%q stderr=%q", exit, err, out, diag)
	}
	if _, err := p.Stderr.Read(prompt[:]); err != io.EOF {
		t.Fatalf("stderr after merge: %v", err)
	}
}
