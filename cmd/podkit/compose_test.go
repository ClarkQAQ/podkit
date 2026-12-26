package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

type composeFixture struct {
	home          storage.Home
	dir, ref, exe string
}

func newComposeFixture(t *testing.T) composeFixture {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64","config":{"Cmd":["/bin/sh"]}}`)
	t.Cleanup(func() {
		containers, err := oci.ListContainers(home)
		if err != nil {
			t.Error(err)
		}
		for _, c := range containers {
			if c.Running {
				if err := stopContainer(c, 0); err != nil {
					t.Error(err)
				}
			}
		}
	})
	return composeFixture{home, t.TempDir(), ref, exe}
}

func (f composeFixture) write(t *testing.T, name, text string) {
	t.Helper()
	text = strings.ReplaceAll(text, "ALPINE_REF", f.ref)
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f composeFixture) cli(t *testing.T, code int, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.exe, append([]string{"podkit", "--home", string(f.home), "compose", "-p", "demo"}, args...)...)
	cmd.Dir = f.dir
	output, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code {
		t.Fatalf("%q: want exit %d, got %v %s", args, code, err, output)
	}
	return string(output)
}

func (f composeFixture) running(t *testing.T, key string) session {
	t.Helper()
	s, err := readSession(f.home.Path("containers/demo-" + key + "-1"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestComposeLifecycle(t *testing.T) {
	f := newComposeFixture(t)
	f.write(t, ".env", "GREETING=one\n")
	f.write(t, "compose.yaml", `services:
  api:
    image: ALPINE_REF
    depends_on:
      db:
        condition: service_healthy
    entrypoint: [sh, -ec]
    command: ["echo api; exec sleep 120"]
    ports:
      - "127.0.0.1:0:8080"
      - target: 5353
        protocol: udp
    environment:
      VALUE: ${GREETING}
    deploy:
      resources:
        limits:
          cpus: "2"
          memory: 128M
  db:
    image: ALPINE_REF
    command: [sh,-ec,"echo db; sleep 0.1; touch /tmp/ready; exec sleep 120"]
    healthcheck:
      test: [CMD, test, -e, /tmp/ready]
      interval: 100ms
      timeout: 2s
      retries: 12
`)
	if out := f.cli(t, 0, "config"); !strings.Contains(out, "VALUE: one") {
		t.Fatal(out)
	}
	if _, err := os.Stat(f.home.Path("compose")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("config changed project state")
	}
	f.cli(t, 0, "up", "-d", "api")
	db, api := f.running(t, "db"), f.running(t, "api")
	ports := strings.Join(api.Ports, ",")
	if strings.Contains(ports, ":0:") || !strings.Contains(ports, ":8080/tcp") || !strings.Contains(ports, ":5353/udp") {
		t.Fatalf("published ports: %s", ports)
	}
	launch, err := readLaunch(f.home.Path("containers/demo-api-1"))
	if err != nil || launch.CPUs != 2 || launch.MemoryMiB != 128 {
		t.Fatalf("limits: CPUs=%d memory=%d MiB, err=%v", launch.CPUs, launch.MemoryMiB, err)
	}
	if out := f.cli(t, 0, "ps"); !strings.Contains(out, "demo_default") || !strings.Contains(out, "healthy") {
		t.Fatal(out)
	}
	if out := f.cli(t, 0, "logs"); !strings.Contains(out, "api | api") || !strings.Contains(out, "db | db") {
		t.Fatal(out)
	}
	if out := f.cli(t, 7, "exec", "-T", "api", "sh", "-c", `echo "$VALUE"; exit 7`); out != "one\n" {
		t.Fatalf("exec: %q", out)
	}
	f.cli(t, 0, "up", "-d")
	if f.running(t, "api").ID != api.ID || f.running(t, "db").ID != db.ID {
		t.Fatal("unchanged containers replaced")
	}
	f.cli(t, 0, "up", "-d", "--force-recreate", "api")
	if f.running(t, "api").ID == api.ID || f.running(t, "db").ID != db.ID {
		t.Fatal("--force-recreate did not target only api")
	}
	api = f.running(t, "api")
	f.write(t, ".env", "GREETING=two\n")
	f.cli(t, 0, "up", "-d", "--no-recreate")
	if f.running(t, "api").ID != api.ID {
		t.Fatal("--no-recreate replaced api")
	}
	f.cli(t, 0, "up", "-d")
	if f.running(t, "api").ID == api.ID || f.running(t, "db").ID != db.ID {
		t.Fatal("wrong container replaced")
	}
	if out := f.cli(t, 0, "exec", "api", "printenv", "VALUE"); out != "two\n" {
		t.Fatalf("exec: %q", out)
	}
	f.cli(t, 0, "stop", "-t", "0")
	if out := f.cli(t, 0, "ps", "-a"); !strings.Contains(out, "demo-api-1") || !strings.Contains(out, db.IPAddress) {
		t.Fatal(out)
	}
	f.cli(t, 0, "start")
	if f.running(t, "db").IPAddress != db.IPAddress {
		t.Fatal("db IP changed")
	}
	f.cli(t, 0, "restart", "-t", "0", "api")
	f.cli(t, 0, "down", "-t", "0")
	if _, err := local.Inspect(f.home, "demo_default"); !errors.Is(err, local.ErrNetworkNotFound) {
		t.Fatalf("leftover project network: %v", err)
	}
}

func TestComposeDependencyFailure(t *testing.T) {
	for _, tc := range []struct{ condition, health, command, reason string }{
		{"service_healthy", "healthcheck: {test: [CMD, /bin/false], interval: 100ms, retries: 1}", "sleep 60", "health check failed"},
		{"service_healthy", "healthcheck: {test: [CMD, sleep, \"10\"], interval: 100ms, timeout: 50ms, retries: 1}", "sleep 60", "health check failed"},
		{"service_completed_successfully", "", "exit 3", "exited with status 3"},
		{"service_completed_successfully", "", "exit 0", ""},
	} {
		t.Run(tc.condition+tc.command, func(t *testing.T) {
			f := newComposeFixture(t)
			f.write(t, "compose.yaml", fmt.Sprintf(`services:
  init:
    image: ALPINE_REF
    command: [sh, -c, %q]
    %s
  api:
    image: ALPINE_REF
    command: [sleep, "60"]
    depends_on:
      init: {condition: %s}
`, tc.command, tc.health, tc.condition))
			if tc.reason == "" {
				f.cli(t, 0, "up", "-d")
				f.running(t, "api")
			} else {
				if out := f.cli(t, 1, "up", "-d"); !strings.Contains(out, tc.reason) {
					t.Fatal(out)
				}
				if _, err := oci.InspectContainer(f.home, "demo-api-1"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("dependent was created")
				}
			}
			f.cli(t, 0, "down", "-t", "0")
		})
	}
}

func TestComposeForeground(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Interrupt cannot be sent to a Windows subprocess")
	}
	f := newComposeFixture(t)
	f.write(t, "compose.yaml", `services:
  web:
    image: ALPINE_REF
    command: [sh, -ec, "echo ready; exec sleep 120"]
`)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.exe, "podkit", "--home", string(f.home), "compose", "-p", "demo", "up")
	cmd.Dir = f.dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, readErr := bufio.NewReader(stdout).ReadString('\n')
	signalErr := cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); err != nil || signalErr != nil || readErr != nil || line != "web | ready\n" {
		t.Fatalf("up: %v, interrupt: %v, log: %q (%v), stderr: %s", err, signalErr, line, readErr, stderr.String())
	}
	info, err := oci.InspectContainer(f.home, "demo-web-1")
	if err != nil || info.Running {
		t.Fatalf("interrupt did not stop web: %v, %v", info, err)
	}
}

func TestComposeProjectIsolation(t *testing.T) {
	f := newComposeFixture(t)
	f.write(t, "compose.yaml", `services:
  api:
    image: ALPINE_REF
    command: [sleep, "120"]
    volumes: [files:/data]
volumes:
  files:
`)
	f.write(t, "shared.yml", `volumes:
  files:
    external: true
    name: demo_files
`)
	other := func(args ...string) string {
		t.Helper()
		return f.cli(t, 0, append([]string{"-p", "other", "-f", "compose.yaml", "-f", "shared.yml"}, args...)...)
	}
	f.cli(t, 0, "up", "-d")
	previous := f.running(t, "api")
	f.cli(t, 0, "up", "-d", "--force-recreate")
	if previous.ID == f.running(t, "api").ID {
		t.Fatal("--force-recreate kept old session")
	}
	other("up", "-d")
	if out := f.cli(t, 1, "down", "-t", "0", "-v"); !strings.Contains(out, "in use by other-api-1") {
		t.Fatal(out)
	}
	if out := other("ps", "-q"); out != "other-api-1\n" {
		t.Fatal(out)
	}
	other("down", "-t", "0", "-v")
	if _, err := os.Stat(f.home.Path("volumes/demo_files")); err != nil {
		t.Fatal("external volume removed", err)
	}
	f.cli(t, 0, "down", "-v")
	if _, err := os.Stat(f.home.Path("volumes/demo_files")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unused project volume retained")
	}
}

func TestComposeNetworksAndVolumes(t *testing.T) {
	f := newComposeFixture(t)
	if _, err := local.Create(f.home, "edge"); err != nil {
		t.Fatal(err)
	}
	f.write(t, "compose.yaml", `services:
  api:
    image: ALPINE_REF
    command: [sleep, "120"]
    networks:
      edge:
      data:
        aliases: [app]
  db:
    image: ALPINE_REF
    command: [sleep, "120"]
    volumes: [content:/data, "./bind:/files"]
    networks:
      data:
        ipv4_address: 10.89.42.2
networks:
  edge:
    external: true
  data:
    ipam:
      config:
        - subnet: 10.89.42.0/24
volumes:
  content:
`)
	f.cli(t, 0, "up", "-d", "api")
	f.cli(t, 0, "up", "-d")
	if out := f.cli(t, 0, "ps", "api"); !strings.Contains(out, "edge") || !strings.Contains(out, "demo_data") || !strings.Contains(out, "10.89.42.3") {
		t.Fatal(out)
	}
	f.cli(t, 0, "exec", "api", "ping", "-c1", "-W2", "db")
	f.cli(t, 0, "exec", "db", "ping", "-c1", "-W2", "app")
	f.cli(t, 0, "exec", "db", "sh", "-ec", "chown 1000:1000 /data; echo kept > /files/host")
	f.cli(t, 0, "exec", "-u", "1000:1000", "db", "sh", "-ec", "echo kept > /data/guest")
	for i := 0; i < 2; i++ {
		if i == 0 {
			f.cli(t, 0, "up", "-d", "--force-recreate", "db")
		} else {
			f.cli(t, 0, "down", "-t", "0")
			f.cli(t, 0, "up", "-d")
		}
		if out := f.cli(t, 0, "exec", "-u", "1000:1000", "db", "cat", "/data/guest"); out != "kept\n" {
			t.Fatalf("volume data lost: %s", out)
		}
	}
	f.cli(t, 0, "down", "-t", "0", "-v")
	if _, err := local.Inspect(f.home, "edge"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.home.Path("volumes/demo_content")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("volume not removed")
	}
	if data, err := os.ReadFile(filepath.Join(f.dir, "bind", "host")); err != nil || string(data) != "kept\n" {
		t.Fatalf("host data: %v, %s", err, data)
	}
}

func TestComposeBuildAndFailure(t *testing.T) {
	f := newComposeFixture(t)
	f.write(t, "compose.yml", `services:
  api:
    build:
      context: .
      dockerfile: api.Dockerfile
      args:
        TEXT: from-project
    platform: linux/arm64
    image: local/service:dev
  worker:
    build: .
    platform: linux/arm64
`)
	f.write(t, "api.Dockerfile", `FROM ALPINE_REF
ARG TEXT
ENV TEXT=$TEXT
CMD ["sleep","120"]
`)
	f.write(t, "Containerfile", `FROM ALPINE_REF
CMD ["sleep","120"]
`)
	f.cli(t, 1, "up", "-d", "--no-build")
	f.cli(t, 0, "up", "-d")
	api, worker := f.running(t, "api"), f.running(t, "worker")
	check := func(want string) {
		t.Helper()
		if out := f.cli(t, 0, "exec", "api", "printenv", "TEXT"); strings.TrimSpace(out) != want {
			t.Fatalf("got %q, want %q", out, want)
		}
	}
	check("from-project")
	f.cli(t, 0, "build", "--build-arg", "TEXT=rebuilt", "api")
	check("from-project")
	f.cli(t, 0, "up", "-d")
	check("rebuilt")
	if f.running(t, "api").ID == api.ID || f.running(t, "worker").ID != worker.ID {
		t.Fatal("wrong container replaced after build")
	}
	api = f.running(t, "api")
	f.write(t, "Containerfile", "FROM ALPINE_REF\nRUN exit 1\n")
	f.cli(t, 0, "up", "-d")
	f.cli(t, 1, "up", "-d", "--build")
	if f.running(t, "api").ID != api.ID || f.running(t, "worker").ID != worker.ID {
		t.Fatal("build error interrupted running containers")
	}
	check("rebuilt")
	f.cli(t, 0, "down", "-t", "0")
}
