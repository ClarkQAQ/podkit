package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
)

const writeStorageProbe = `
for file in /tmp/probe /bind/probe /data/probe; do
  printf xyz 2>/dev/null >"$file" || :
  printf '<%s>' "$(cat "$file")"
done
echo`

func TestCLIStorageSizes(t *testing.T) {
	f := newComposeFixture(t)
	cli := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, f.dir, 0, want, append([]string{"--home", string(f.home)}, args...)...)
	}
	script := `if [ -s /tmp/key ]; then cat /tmp/key; else echo keep >/tmp/key; fi
` + writeStorageProbe
	cli("<><x><xy>\n", "run", "--pull", "never", "--name", "app", "--network", "off",
		"--rootfs-size", "4KiB", "--mount-size", "/bind=1", "--mount", ".:/bind",
		"--volume", "files:/data", "--mount-size", "/data=2", f.ref, "sh", "-ec", script)
	cli("xy", "run", "--pull", "never", "--volume", "files:/other:ro", f.ref, "cat", "/other/probe")

	// Opening through the SDK can update both persistent limits without
	// changing the CLI launch settings. A plain start must inherit them.
	vm, _, err := oci.Open(t.Context(), "", oci.Options{Home: f.home, Name: "app", Args: []string{"sh"}}, podkit.Config{
		RootFSSizeBytes: new(int64(8192)),
		Volumes: []podkit.Volume{
			{Dir: f.home.Path("volumes/files"), GuestPath: "/data", SizeBytes: new(int64(3))},
			{Dir: f.home.Path("volumes/sdk"), GuestPath: "/sdk", SizeBytes: new(int64(2))},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	cli("xy", "run", "--pull", "never", "--volume", "sdk:/sdk", f.ref, "sh", "-c", "printf xyz 2>/dev/null >/sdk/file; cat /sdk/file")
	cli("keep\n<xyz><x><xyz>\n", "start", "app")
	cli("keep\n<><xyz><x>\n", "restart", "--rootfs-size=4k", "--mount-size=/bind=0", "--mount-size=/data=1", "app")
	cli("keep\n<xyz><xyz><xyz>\n", "start", "--rootfs-size=0", "--mount-size=/data=0", "app")
	cli("keep\n<xyz><xyz><xyz>\n", "start", "app")
	cli("bg\n", "run", "-d", "--pull", "never", "--name", "bg", "--network", "off",
		"--rootfs-size", "4kiB", "--mount", ".:/bind", "--volume", "files:/data", f.ref, "sleep", "120")
	cli("", "exec", "bg", "sh", "-ec", "echo kept >/tmp/key")
	cli("bg\n", "restart", "-t", "0", "--rootfs-size", "8KiB", "--mount-size", "/data=2", "bg")
	cli("kept\n<xyz><xyz><xy>\n", "exec", "bg", "sh", "-ec", script)
	cli("bg\n", "stop", "-t", "0", "bg")
}

func TestStorageSizesCompatibility(t *testing.T) {
	cfg := launchConfig{Mounts: mounts{{HostPath: "/host", GuestPath: "/bind"}}}
	data, err := json.Marshal(cfg)
	if err != nil || string(data) != `{"mounts":[{"HostPath":"/host","GuestPath":"/bind","ReadOnly":false}]}` {
		t.Fatalf("changed input to existing Compose config hashes: %s, %v", data, err)
	}
	cfg.Volumes = []volumeMount{{Name: "db", Target: "/first"}, {Name: "db", Target: "/second"}}
	sizes := storageSizes{"/second": 123}
	if err := sizes.resolve(cfg); err != nil || sizes["/first"] != 123 {
		t.Fatalf("first mount should seed with the same volume limit: %v, %v", sizes, err)
	}
}

func TestInvalidStorageFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--rootfs-size", "-1"},
		{"--rootfs-size", "9223372036854775808"},
		{"--rootfs-size", "0.0001KiB"},
		{"--rootfs-size", "1e-999"},
		{"--volume", "db:/a", "--mount-size", "/a=8192PiB"},
		{"--volume", "data:relative"},
		{"--mount-size", "/=1m"},
		{"--mount-size", "/missing=2GiB"},
		{"--mount-size", "invalid"},
		{"--volume", "db:/a", "--volume", "db:/b", "--mount-size", "/a=1", "--mount-size", "/b=2"},
	} {
		code, err := execute("run", append(args, "--home", t.TempDir(), "--pull", "never", "alpine"))
		if code != 2 || err == nil {
			t.Errorf("%q: got %d, %v", args, code, err)
		}
	}
}

func TestComposeVolumeAliasesAcrossServices(t *testing.T) {
	f := newComposeFixture(t)
	const config = `services:
  api:
    image: ALPINE_REF
    command: [sleep, "120"]
    volumes: [alias:/data]
  db:
    image: ALPINE_REF
    command: [sleep, "120"]
    volumes: [files:/storage]
volumes:
  alias: {name: shared}
  files: {name: shared, x-podkit-size: 2}
`
	f.write(t, "compose.yaml", config)
	f.cli(t, 0, "up", "-d", "api")
	id := f.running(t, "api").ID
	probe := func(want string) {
		t.Helper()
		out := f.cli(t, 0, "exec", "-T", "api", "sh", "-c", "printf xyz 2>/dev/null >/data/file; cat /data/file")
		if out != want {
			t.Errorf("volume contains %q, want %q", out, want)
		}
	}
	probe("xy")
	f.write(t, "compose.yaml", strings.Replace(config, "alias: {name: shared}", "alias: {name: shared, x-podkit-size: 0}", 1))
	for _, args := range [][]string{{"config"}, {"up", "-d"}, {"restart", "-t", "0", "api"}} {
		if out := f.cli(t, 1, args...); !strings.Contains(out, "conflicting sizes") {
			t.Fatal(out)
		}
	}
	if f.running(t, "api").ID != id {
		t.Fatal("invalid settings restarted the service")
	}
	f.write(t, "compose.yaml", strings.Replace(config, ", x-podkit-size: 2", "", 1))
	f.cli(t, 0, "restart", "-t", "0", "api")
	probe("xy")
	f.write(t, "compose.yaml", strings.Replace(config, "x-podkit-size: 2", "x-podkit-size: 0", 1))
	f.cli(t, 0, "restart", "-t", "0", "api")
	probe("xyz")
	f.cli(t, 0, "down", "-v", "-t", "0")
}

func TestComposeVolumeSeedRetry(t *testing.T) {
	f := newComposeFixture(t)
	const config = `services:
  api:
    image: ALPINE_REF
    command: [sleep, "120"]
    volumes: [files:/etc]
volumes:
  files: {x-podkit-size: 1}
`
	f.write(t, "compose.yaml", config)
	for _, args := range [][]string{{"up", "-d"}, {"up", "-d"}, {"start"}} {
		if out := f.cli(t, 1, args...); !strings.Contains(out, syscall.ENOSPC.Error()) {
			t.Fatal(out)
		}
	}
	f.write(t, "compose.yaml", strings.Replace(config, "size: 1", "size: 8MiB", 1))
	f.cli(t, 0, "up", "-d")
	f.cli(t, 0, "stop", "-t", "0")
	vm, _, err := oci.Open(t.Context(), "", oci.Options{Home: f.home, Name: "demo-api-1"}, podkit.Config{
		Volumes: []podkit.Volume{{Dir: f.home.Path("volumes/demo_files"), GuestPath: "/etc", SizeBytes: new(int64(1))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	f.cli(t, 0, "up", "-d")
	if out := f.cli(t, 0, "exec", "-T", "api", "sh", "-c", "printf xyz 2>/dev/null >/etc/probe; cat /etc/probe"); out != "" {
		t.Fatalf("replayed stale volume size: %q", out)
	}
	f.cli(t, 0, "down", "-v", "-t", "0")
}

func TestComposeStorageSizes(t *testing.T) {
	f := newComposeFixture(t)
	if err := os.Mkdir(filepath.Join(f.dir, "shared"), 0755); err != nil {
		t.Fatal(err)
	}
	config := func(root string, bind, volume int) {
		t.Helper()
		f.write(t, "compose.yaml", fmt.Sprintf(`services:
  api:
    image: ALPINE_REF
    command: [sleep, "120"]
    environment: {TEXT: saved}
    x-podkit-size: %s
    volumes:
      - type: bind
        source: ./shared
        target: /bind
        x-podkit-size: %d
      - files:/data
volumes:
  files:
    x-podkit-size: %d
`, root, bind, volume))
	}
	probe := func(want string) {
		t.Helper()
		out := f.cli(t, 0, "exec", "-T", "api", "sh", "-ec", `cat /tmp/key; echo "$TEXT"`+writeStorageProbe)
		if out != "keep\nsaved\n"+want+"\n" {
			t.Fatalf("unexpected storage result %q, wanted %q", out, want)
		}
	}
	config("4KiB", 1, 2)
	if out := f.cli(t, 0, "config"); strings.Count(out, "x-podkit-size:") != 3 {
		t.Fatal(out)
	}
	f.cli(t, 0, "up", "-d")
	before := f.running(t, "api")
	f.cli(t, 0, "exec", "-T", "api", "sh", "-ec", "echo keep >/tmp/key")
	probe("<><x><xy>")
	config("8KiB", 1, 2)
	f.cli(t, 0, "up", "-d")
	after := f.running(t, "api")
	if before.ID == after.ID || before.IPAddress != after.IPAddress {
		t.Fatalf("expected a restart at %s, got %+v", before.IPAddress, after)
	}
	probe("<xyz><x><xy>")
	f.cli(t, 0, "up", "-d")
	config("invalid", 1, 2)
	f.cli(t, 1, "restart", "-t", "0")
	f.cli(t, 1, "up", "-d")
	if f.running(t, "api").ID != after.ID {
		t.Fatal("unchanged or invalid settings restarted the service")
	}
	config("4096", 0, 1)
	f.cli(t, 0, "restart", "-t", "0")
	probe("<><xyz><x>")
	f.cli(t, 0, "down", "-v", "-t", "0")
}

func TestComposeStorageSources(t *testing.T) {
	f := newComposeFixture(t)
	const config = `services:
  api:
    image: ALPINE_REF
    command: [sleep, "120"]
    volumes:
      - type: bind
        source: .
        target: /bind
        x-podkit-size: 1MiB
      - files:/data
      - alias:/alias
volumes:
  files: {name: shared, x-podkit-size: 2MiB}
  alias: {name: shared}
`
	f.write(t, "compose.yaml", config)
	f.cli(t, 0, "up", "-d")
	id := f.running(t, "api").ID
	f.cli(t, 0, "up", "-d")
	if f.running(t, "api").ID != id {
		t.Fatal("unchanged aliased volume restarted the service")
	}
	for _, change := range []string{
		strings.Replace(config, "name: shared", "name: replacement", 1),
		strings.Replace(config, "alias: {name: shared}", "alias: {name: replacement}", 1),
		strings.Replace(config, "source: .", "source: ./other", 1),
		strings.Replace(config, "files:/data", "{type: bind, source: ./other, target: /data, x-podkit-size: 1MiB}", 1),
	} {
		f.write(t, "compose.yaml", change)
		for _, action := range []string{"start", "restart"} {
			if out := f.cli(t, 1, action); !strings.Contains(out, "mount source changed") {
				t.Fatalf("%s: %s", action, out)
			}
		}
	}
	f.write(t, "compose.yaml", strings.Replace(config, "alias: {name: shared}", "alias: {name: shared, x-podkit-size: 1MiB}", 1))
	if out := f.cli(t, 1, "up", "-d"); !strings.Contains(out, "conflicting sizes") {
		t.Fatal(out)
	}
	if f.running(t, "api").ID != id {
		t.Fatal("invalid storage changes restarted the service")
	}
	f.cli(t, 0, "exec", "-T", "api", "true")
	f.write(t, "compose.yaml", config)
	f.cli(t, 0, "down", "-v", "-t", "0")
}
