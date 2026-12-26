package main

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "podkit" {
		os.Args = os.Args[1:]
		main()
	}
	os.Exit(m.Run())
}

func checkCLI(t *testing.T, cwd string, code int, want string, args ...string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, append([]string{"podkit"}, args...)...)
	cmd.Dir = cwd
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	if got := cmd.ProcessState.ExitCode(); got != code || string(out) != want {
		t.Fatalf("podkit %q: exit %d, output %q; want %d, %q", args, got, out, code, want)
	}
}

func cacheAlpine(t *testing.T, home, cfg string) string {
	t.Helper()
	digest := strings.Repeat("a", 64)
	dir := filepath.Join(home, "oci", "images", digest)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0644); err != nil {
		t.Fatal(err)
	}
	src, err := gzip.NewReader(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(filepath.Join(dir, "rootfs.tar"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	if err := errors.Join(err, src.Close(), dst.Close()); err != nil {
		t.Fatal(err)
	}
	return "alpine@sha256:" + digest
}

func TestRunStdin(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script, input, output, remaining string
	}{
		{"unused", "echo guest", "echo next\n", "guest\n", "echo next\n"},
		{"partial", "dd bs=1 count=1 2>/dev/null", "xecho next\n", "x", "echo next\n"},
		{"poll", `read -t 2 line && echo "$line"`, "guest\necho next\n", "guest\n", "echo next\n"},
		{"eof", "cat", "hello\nworld\n", "hello\nworld\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			_, err = io.WriteString(w, tc.input)
			if err := errors.Join(err, w.Close()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "podkit", "--home", home, "run", "--pull", "never", "--network", "off", ref, "sh", "-c", tc.script)
			cmd.Stdin = r
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != tc.output {
				t.Fatalf("guest output %q, %v, want %q", out, err, tc.output)
			}
			left, err := io.ReadAll(r)
			if err != nil || string(left) != tc.remaining {
				t.Fatalf("remaining stdin %q, %v, want %q", left, err, tc.remaining)
			}
		})
	}
}

func TestDefaultHomeAndHostname(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, filepath.Join(home, ".podkit"), `{"os":"linux","architecture":"arm64"}`)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	checkCLI(t, t.TempDir(), 0, "podkit\npodkit\n", "run", "--pull", "never", "--network", "off",
		ref, "sh", "-c", "uname -n && cat /proc/sys/kernel/hostname")
}

func TestContainerHostname(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	const probe = `uname -n; cat /proc/sys/kernel/hostname /etc/hostname; cd /etc; cat ./hostname; echo "$HOSTNAME"`
	check := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, home, 0, strings.Repeat(want+"\n", 5), append([]string{"--home", "."}, args...)...)
	}
	check("dev", "run", "--name", "dev", "--pull", "never", "--network", "off", ref, "sh", "-ec", probe)
	checkCLI(t, home, 0, "", "--home", ".", "rename", "dev", "app")
	check("app", "start", "app")
	check("worker", "run", "--name", "app", "--hostname", "worker", "--pull", "never", "--network", "off", ref, "sh", "-ec", probe)
	checkCLI(t, home, 0, "", "--home", ".", "rename", "app", "dev")
	check("worker", "start", "dev")
}

func TestContainerResolvesOwnHostname(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	checkCLI(t, home, 0, "builder.lan\n", "--home", ".", "run", "--name", "dev", "--hostname", "builder.lan", "--pull", "never",
		ref, "sh", "-ec", `
			hostname -f
			ip=$(hostname -i)
			ip -4 addr | grep -F "inet $ip/" | grep -q ' eth0$'
			getent hosts builder | grep -Fq "$ip"
			echo '192.0.2.1 example' >> /etc/hosts`)
	checkCLI(t, home, 0, "127.0.0.1\n192.0.2.1 example\n", "--home", ".", "run", "--name", "dev", "--network", "off", "--pull", "never",
		ref, "sh", "-ec", `hostname -i; grep example /etc/hosts; ! grep -q builder /etc/hosts`)
}

func TestRunCachedImage(t *testing.T) {
	cwd := t.TempDir()
	ref := cacheAlpine(t, filepath.Join(cwd, "home"), `{"os":"linux","architecture":"arm64","config":{
		"Entrypoint":["/bin/sh","-c"],
		"Cmd":["test ! -e /tmp/marker && echo $VALUE $LANG"],
		"Env":["VALUE=default","LANG=en_US.UTF-8"],"User":"root","WorkingDir":"/etc"
	}}`)
	runImage := func(code int, want string, args ...string) {
		t.Helper()
		flags := []string{"run", "--home", "home", "--pull", "never", "--network", "off"}
		checkCLI(t, cwd, code, want, append(flags, args...)...)
	}
	runImage(7, "cli=value extra arg with spaces\n/tmp\n65534\n42\n",
		"-e", "VALUE=cli=value", "-e", "MORE=extra", "--dir", "/tmp", "--user", "nobody:42",
		ref, `echo "$VALUE $MORE $1"; pwd; id -u; id -g; echo written >marker || exit 1; exit 7`, "sh", "arg with spaces")
	runImage(0, "default en_US.UTF-8\n", ref)
	runImage(0, "default C\n", "-e", "LANG=C", ref)
	runImage(0, "", "--name", "demo", ref, "echo saved >marker")
	runImage(0, "saved\n", "--name", "demo", ref, "cat /etc/marker")
	runImage(0, "", ref, "test ! -e /etc/marker")
	for _, flag := range []string{"--data", "--data-dir"} {
		path := filepath.Join("disks", flag[2:])
		runImage(0, "", flag, path, ref, "echo disk >marker")
		runImage(0, "disk\n", flag, path, ref, "cat marker")
		if _, err := os.Stat(filepath.Join(cwd, "home", path)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPortRollback(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64","config":{"Cmd":["/missing"]}}`)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	for _, duplicate := range []bool{false, true} {
		args := []string{"run", "--home", home, "--pull", "never", "--network", "off", "-p", addr + ":8080"}
		if duplicate {
			args = append(args, "-p", addr+":8081")
		}
		_, err := run(append(args, ref))
		var bind *net.OpError
		if duplicate && !errors.As(err, &bind) || !duplicate && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("duplicate=%v: %v", duplicate, err)
		}
		rebound, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		rebound.Close()
	}
}

func TestHomeSnapshot(t *testing.T) {
	root, err := testguest.Path()
	if err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	snap := filepath.Join("sessions", "test.snap")
	checkCLI(t, cwd, 0, "", "--rootfs", root, "--platform", "linux/arm64", "--network", "off", "--home", "home", "--save", snap, "--", "sh", "-c", "echo saved >/tmp/marker")
	if _, err := os.Stat(filepath.Join(cwd, "home", snap)); err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, "saved\n", "--network", "off", "--home", "home", "--restore", snap, "--", "cat", "/tmp/marker")
	absolute := filepath.Join(cwd, "outside.ugfs")
	checkCLI(t, cwd, 0, "", "--rootfs", root, "--platform", "linux/arm64", "--network", "off", "--home", "home", "--data", absolute, "--", "sh", "-c", "echo disk >/tmp/marker")
	checkCLI(t, cwd, 0, "disk\n", "--rootfs", root, "--platform", "linux/arm64", "--network", "off", "--home", "other", "--data", absolute, "--", "cat", "/tmp/marker")
}

func TestParsePort(t *testing.T) {
	for spec, want := range map[string]portMapping{
		"0:1":                 {"tcp", "127.0.0.1:0", 1},
		"65535:65535/tcp":     {"tcp", "127.0.0.1:65535", 65535},
		"0.0.0.0:5353:53/udp": {"udp", "0.0.0.0:5353", 53},
		"[::1]:8080:80":       {"tcp", "[::1]:8080", 80},
	} {
		if got, err := parsePort(spec); err != nil || got != want {
			t.Errorf("parsePort(%q) = %+v, %v; want %+v", spec, got, err, want)
		}
	}
	for _, spec := range []string{"", "80", ":80", "80:", "80:0", "-1:80", "65536:80", "80:65536", ":80:80", "::1:1:80", "1:80/", "1:80/sctp", "1:80/udp/tcp"} {
		if p, err := parsePort(spec); err == nil {
			t.Errorf("parsePort(%q) accepted as %+v", spec, p)
		}
	}
}
