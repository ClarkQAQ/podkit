package main

import (
	"bytes"
	"context"
	"encoding/gob"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestExecCommand(t *testing.T) {
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["sleep","120"],"Env":["FIRST=image","SECOND=value"],"User":"123:456","WorkingDir":"/tmp"}}`)
	vm, base, err := oci.Open(t.Context(), ref, oci.Options{Name: "dev", Home: home, Pull: oci.PullNever}, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	base.Capabilities = 1 << 18
	main, err := vm.Spawn(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	closeSession, err := startSession(t.Context(), home.Path("containers/dev"), vm, main, base, networkInfo{})
	if err != nil {
		t.Fatal(err)
	}
	defer closeSession()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(code int, in, out, diag string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, append([]string{"podkit", "--home", string(home), "exec"}, args...)...)
		cmd.Stdin = strings.NewReader(in)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || stdout.String() != out || stderr.String() != diag {
			t.Fatalf("exec %q: %v, %v; stdout %.100q, stderr %.100q", args, cmd.ProcessState, err, stdout.String(), stderr.String())
		}
	}
	run(0, "", "CapEff:\t0000000000040000\n", "", "dev", "grep", "^CapEff:", "/proc/self/status")
	run(0, "", "CapEff:\t00000000000400c0\n", "", "-u", "0", "dev", "grep", "^CapEff:", "/proc/self/status")
	payload := strings.Repeat("\x00\xff字\n", 20000)
	run(7, payload, "abc=d value / 22:33\n"+payload, "diagnostic\n", "-i", "-w", "/", "-u", "22:33", "-e", "FIRST=abc=d", "dev", "sh", "-ec",
		`test -e /proc/1/stat; echo "$FIRST $SECOND $PWD $(id -u):$(id -g)"; cat >/tmp/file; cat /tmp/file; echo diagnostic >&2; exit 7`)
	run(0, "ignored", "image /tmp 123:456\n"+payload, "", "dev", "sh", "-ec", `echo "$FIRST $PWD $(id -u):$(id -g)"; cat; cat file`)
	run(0, "hello\n", "hello\r\nread hello\r\n", "", "-it", "dev", "sh", "-ec", `test -t 0; read line; echo "read $line" >&2`)
	run(0, "", "done", "", "dev", "sh", "-c", "sleep 60 & printf done")
	if code, err := execCommand([]string{"--home", string(home), "dev", "no-such-executable"}); code != 127 || err == nil {
		t.Fatalf("missing program: %d, %v", code, err)
	}
	if err := main.Signal("KILL"); err != nil {
		t.Fatal(err)
	}
}

func TestExecPTY(t *testing.T) {
	vm, err := podkit.Open(t.Context(), podkit.Config{Platform: podkit.LinuxARM64, RootFS: testguest.Open(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer server.Close()
		serveExec(t.Context(), server, vm, podkit.Command{})
	}()
	enc, dec := gob.NewEncoder(client), gob.NewDecoder(client)
	send := func(v any) {
		t.Helper()
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(want string) {
		t.Helper()
		var output bytes.Buffer
		for !strings.Contains(output.String(), want) {
			var f execFrame
			if err := dec.Decode(&f); err != nil || len(f.Data) == 0 || f.Stderr {
				t.Fatalf("waiting for %q, got %q, %+v, %v", want, output.String(), f, err)
			}
			output.Write(f.Data)
		}
	}
	send(podkit.Command{PTY: true, Cols: 90, Rows: 33, Path: "sh", Args: []string{"-ec", "stty size; read line; stty size; exec cat"}})
	wait("33 90\r\n")
	send(execFrame{Cols: 105, Rows: 40})
	send(execFrame{Data: []byte("ok\r")})
	wait("40 105\r\n")
	send(execFrame{Data: []byte{3}})
	var end execFrame
	if err := dec.Decode(&end); err != nil || end.Code != 130 {
		t.Fatalf("Ctrl+C: %+v, %v", end, err)
	}
}
