package main

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func init() { workerPrefix = []string{"podkit"} }

func TestWorkerSettingsFrame(t *testing.T) {
	const prefix = `{"service":"`
	for _, size := range []int{512, 1536, 8180, 16384} {
		service := strings.Repeat("a", size-len(prefix)-2)
		reader := bufio.NewReader(strings.NewReader(prefix + service + "\"}\n\x01"))
		cfg, err := readWorkerSettings(reader)
		if err != nil || cfg.Service != service {
			t.Fatalf("settings length %d: %v", size, err)
		}
		if ack, err := reader.ReadByte(); err != nil || ack != 1 {
			t.Fatalf("settings length %d: ACK %d, %v", size, ack, err)
		}
	}
}

func TestDetachedProjectOwner(t *testing.T) {
	f := newComposeFixture(t)
	f.write(t, "compose.yaml", `services:
  api:
    image: ALPINE_REF
    command: [sleep, "60"]
    network_mode: none
`)
	f.cli(t, 0, "up", "-d")
	f.cli(t, 0, "stop", "-t", "1")
	cmd := exec.CommandContext(t.Context(), f.exe, "podkit", "--home", string(f.home), "run", "--network", "off", "--name", "demo-api-1", f.ref, "true")
	if out, err := cmd.CombinedOutput(); err == nil || !bytes.Contains(out, []byte("project owner")) {
		t.Fatalf("standalone run replaced Compose launch metadata: %v, %s", err, out)
	}
	f.cli(t, 0, "down")
}

func TestDetachedWorker(t *testing.T) {
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["sleep","60"]}}`)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	call := func(args ...string) (string, string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, append([]string{"podkit", "--home", string(home)}, args...)...)
		var out, diag bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diag
		cmd.WaitDelay = 2 * time.Second
		if err := cmd.Run(); err != nil && (ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() == 0) {
			t.Fatalf("detached launch %q: %v, stderr %q", args, err, diag.String())
		}
		return out.String(), diag.String(), cmd.ProcessState.ExitCode()
	}
	t.Cleanup(func() {
		if c, err := oci.InspectContainer(home, "server"); err == nil && c.Running {
			if err := stopContainer(c, 0); err != nil {
				t.Error(err)
			}
		}
	})
	out, diag, code := call("run", "-d", "--network", "off", "--pull", "never", "--name", "server", ref, "/missing")
	if code != 1 || out != "" || !strings.Contains(diag, "/missing") {
		t.Fatalf("failed startup: %d, stdout %q, stderr %q", code, out, diag)
	}
	start := func(args ...string) string {
		t.Helper()
		out, diag, code := call(args...)
		if code != 0 || out != "server\n" || !strings.HasPrefix(diag, "tcp 127.0.0.1:") || !strings.HasSuffix(diag, " -> 8080\n") {
			t.Fatalf("startup: %d, stdout %q, stderr %q", code, out, diag)
		}
		c, err := oci.InspectContainer(home, "server")
		if err != nil || !c.Running {
			t.Fatalf("detached VM: %+v, %v", c, err)
		}
		s, err := readSession(c.Dir)
		if err != nil || !s.Detached || len(s.Ports) != 1 || s.Address == "" {
			t.Fatalf("session not ready: %+v, %v", s, err)
		}
		return s.ID
	}
	first := start("run", "-d", "--network", "off", "--pull", "never", "--name", "server", "-p", "0:8080", ref)
	second := start("restart", "--detach", "server")
	if second == first {
		t.Fatal("restart kept the old session")
	}
	checkCLI(t, string(home), 0, "server\n", "stop", "--home", ".", "server")
	start("start", "-d", "server")
}

func TestDetachedParentDisappears(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started, stopped := make(chan struct{}, 1), make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
			select {
			case stopped <- struct{}{}:
			default:
			}
		case <-ctx.Done():
		}
	}))
	defer server.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "podkit", "run", "-d", "--home", t.TempDir(), "--name", "aborted", server.Listener.Addr().String()+"/app")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("pull never started")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("worker kept pulling after parent exit")
	}
}
