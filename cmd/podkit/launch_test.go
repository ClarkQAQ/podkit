package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestCapabilityFlags(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--cap-add", "CAP_UNKNOWN", "app"},
		{"--cap-add=ALL", "--rootfs", "root.tar"},
	} {
		if code, err := run(args); code != 2 || err == nil || !strings.Contains(err.Error(), "cap-add") {
			t.Fatalf("podkit %q: exit %d, %v", args, code, err)
		}
	}
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	const both = "CapEff:\t00000000002400c0\n"
	checkCLI(t, home, 0, both, "run", "--home", ".", "--pull", "never", "--name", "captest", "--network", "off",
		"--platform", "arm64", "--cap-add", "SYS_ADMIN", "--cap-add=CAP_SYS_CHROOT", "--cap-add", "SYS_ADMIN",
		ref, "grep", "^CapEff:", "/proc/self/status")
	for _, action := range []string{"start", "restart"} {
		checkCLI(t, home, 0, both, action, "--home", ".", "--pull", "never", "captest")
	}
	root, err := testguest.PathFor("amd64")
	if err != nil {
		t.Fatal(err)
	}
	checkCLI(t, home, 0, "CapEff:\t0000000000040000\n", "--rootfs", root, "--platform", "amd64", "--network", "off",
		"--cap-add", "sys_chroot", "--", "grep", "^CapEff:", "/proc/self/status")
	checkCLI(t, home, 0, "CapEff:\t0000000000000000\n", "--rootfs", root, "--platform", "amd64", "--network", "off",
		"--", "grep", "^CapEff:", "/proc/self/status")
}

func TestImageUserSwitch(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	const status = "^CapEff:|^NoNewPrivs:"
	checkCLI(t, home, 0, "65534\n65534\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\n", "run", "--home", ".", "--pull", "never", "--network", "off",
		ref, "su", "-s", "/bin/sh", "nobody", "-c", "id -u; id -g; grep -E '"+status+"' /proc/self/status")
	checkCLI(t, home, 0, "CapEff:\t0000000000000000\nNoNewPrivs:\t0\n", "run", "--home", ".", "--pull", "never", "--network", "off",
		"--user", "nobody", ref, "grep", "-E", status, "/proc/self/status")
}

func TestStartExistingContainer(t *testing.T) {
	cwd := t.TempDir()
	home := storage.Home(filepath.Join(cwd, "state"))
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["echo","image default"]}}`)
	if err := os.Mkdir(filepath.Join(cwd, "shared"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "shared", "msg"), []byte("mounted\n"), 0644); err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, "hello world /tmp\nmounted\n", "run", "--home", "state", "--name", "app", "--network", "off", "--pull", "never",
		"--dir", "/tmp", "-e", "MSG=hello world", "--mount", "shared:/shared:ro", ref, "sh", "-ec",
		`echo "$MSG $PWD"; cat /shared/msg; if test -f saved; then cat saved; fi; echo persisted >saved`)
	checkCLI(t, cwd, 0, "", "--home", "state", "rename", "app", "other")
	checkCLI(t, t.TempDir(), 0, "hello world /tmp\nmounted\npersisted\n", "--home", string(home), "container", "start", "--pull", "never", "other")
	if code, err := run([]string{"start", "--home", string(home), "missing"}); code != 1 || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("start missing: %d, %v", code, err)
	}
	// A container from before launch settings were saved still has a pinned image.
	if err := os.Remove(home.Path("containers/other/launch.json")); err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, "image default\n", "start", "--home=state", "other")
	if cfg, err := readLaunch(home.Path("containers/other")); err != nil || cfg.Network != "podkit" {
		t.Fatalf("legacy container network: %q, %v", cfg.Network, err)
	}
}

func TestForegroundLifecycle(t *testing.T) {
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["sleep","120"]}}`)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dir := home.Path("containers/server")
	start := func(previous string, args ...string) (session, func(int)) {
		t.Helper()
		cmd := exec.CommandContext(ctx, exe, append([]string{"podkit", "--home", string(home)}, args...)...)
		var log bytes.Buffer
		cmd.Stderr = &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		wait := func(code int) {
			t.Helper()
			err := <-done
			if cmd.ProcessState.ExitCode() != code {
				t.Fatalf("want exit %d, got %v (%v): %s", code, cmd.ProcessState, err, log.String())
			}
		}
		for {
			if s, err := readSession(dir); err == nil && s.ID != previous {
				if len(s.Ports) != 2 || !strings.HasSuffix(s.Ports[0], ":8080/tcp") || !strings.HasSuffix(s.Ports[1], ":5353/udp") || strings.Contains(s.Ports[0], ":0:") {
					t.Fatalf("published ports: %v", s.Ports)
				}
				return s, wait
			}
			select {
			case err := <-done:
				t.Fatalf("early exit: %v, %s", err, log.String())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	s, first := start("", "run", "--network", "off", "--name", "server", "--pull", "never", "-p", "0:8080", "-p", "0:5353/udp", ref)
	if code, err := run([]string{"start", "--home", string(home), "server"}); code != 1 || err == nil {
		t.Fatalf("second start: %d, %v", code, err)
	}
	_, second := start(s.ID, "restart", "--pull", "never", "server")
	first(143)
	checkCLI(t, string(home), 0, "server\n", "container", "stop", "--home", ".", "-t", "0", "server")
	second(137)
	c, err := oci.InspectContainer(home, "server")
	if err != nil || c.Running {
		t.Fatalf("after stop: %+v, %v", c, err)
	}
	if _, err := readSession(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session after stop: %v", err)
	}
}
