package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestDetachedExecAndLogs(t *testing.T) {
	home := storage.Home(filepath.Join(t.TempDir(), strings.Repeat("long-home-", 11)))
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["sh"]}}`)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "podkit", "run", "--home", string(home), "-di", "--pull", "never", "--network", "off",
		"-e", "MSG=shared", ref, "sh", "-c", `echo ready; echo diagnostic >&2; exec cat`)
	out, err := cmd.CombinedOutput()
	name := strings.TrimSpace(string(out))
	if err != nil || name == "" {
		t.Fatalf("detached run: %q, %v", out, err)
	}
	t.Cleanup(func() {
		if c, err := oci.InspectContainer(home, name); err == nil && c.Running {
			if err := stopContainer(c, 0); err != nil {
				t.Error(err)
			}
		}
	})
	checkCLI(t, string(home), 7, name+"\nshared\n", "--home", ".", "container", "exec", name, "sh", "-ec",
		`test -e /proc/1/stat; uname -n; echo "$MSG" | tee /tmp/shared; exit 7`)
	checkCLI(t, string(home), 0, "shared\r\n", "exec", "--home", ".", "-it", name, "cat", "/tmp/shared")
	c, err := oci.InspectContainer(home, name)
	if err != nil || !c.Running {
		t.Fatalf("exec stopped container: %+v, %v", c, err)
	}
	s, err := readSession(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	// A client that has not sent a command must not hold up container stop.
	idle, err := dialSession(s)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	active := exec.CommandContext(ctx, exe, "podkit", "--home", string(home), "exec", name, "sh", "-c", "echo live; exec sleep 60")
	stdout, err := active.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := active.Start(); err != nil {
		t.Fatal(err)
	}
	var ready [5]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil || string(ready[:]) != "live\n" {
		t.Fatalf("waiting for exec: %q, %v", ready, err)
	}
	if err := stopContainer(c, 0); err != nil {
		t.Fatal(err)
	}
	if err := active.Wait(); err == nil || active.ProcessState.ExitCode() != 137 {
		t.Fatalf("exec during stop: %v, %v", active.ProcessState, err)
	}
	checkCLI(t, string(home), 0, "ready\ndiagnostic\n", "logs", "--home", ".", "-f", name)
	if _, err := os.Lstat(filepath.Join(c.Dir, "control.sock")); !os.IsNotExist(err) {
		t.Fatalf("leftover control socket: %v", err)
	}
	if code, err := execCommand([]string{"--home", string(home), name, "sh"}); code != 1 || err == nil {
		t.Fatalf("exec in stopped container: %d %v", code, err)
	}
}
