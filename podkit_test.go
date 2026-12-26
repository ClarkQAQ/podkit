package podkit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/guest/hostcmd"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/storage/disk"
	"github.com/ClarkQAQ/podkit/storage/snapshot"
)

func open(t *testing.T, cfg podkit.Config) *podkit.VM {
	t.Helper()
	if cfg.Restore == nil {
		cfg.Platform = podkit.LinuxARM64
		cfg.RootFS = testguest.Open(t)
	}
	v, e := podkit.Open(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}
func shell(t *testing.T, v *podkit.VM, script string) podkit.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r, e := v.Exec(ctx, podkit.Command{Path: "/bin/sh", Args: []string{"-c", script}, User: "root"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestAlpineExec(t *testing.T) {
	v := open(t, podkit.Config{MemoryMiB: 128})
	r := shell(t, v, "cat /etc/alpine-release; uname -m; echo guest-error >&2; exit 7")
	if string(r.Stdout) != "3.24.4\naarch64\n" || string(r.Stderr) != "guest-error\n" || r.ExitCode != 7 {
		t.Fatalf("%+v", r)
	}
}

func TestVForkExec(t *testing.T) {
	for _, interpret := range []bool{false, true} {
		vm := open(t, podkit.Config{Interpret: interpret})
		r := shell(t, vm, "cd /tmp && touch test && find . -type f -exec echo '{}' +")
		if r.ExitCode != 0 || string(r.Stdout) != "./test\n" {
			t.Fatalf("interpreter=%t: %+v", interpret, r)
		}
	}
}

func TestRootArchive(t *testing.T) {
	b, e := io.ReadAll(testguest.Open(t))
	if e != nil {
		t.Fatal(e)
	}
	vm, e := podkit.Open(t.Context(), podkit.Config{RootFS: bytes.NewReader(b)})
	if e != nil {
		t.Fatal(e)
	}
	defer vm.Close()
	if r := shell(t, vm, "cat /etc/alpine-release"); string(r.Stdout) != "3.24.4\n" {
		t.Fatal(r)
	}
	for _, r := range []io.Reader{nil, bytes.NewReader([]byte("bad root"))} {
		if v, err := podkit.Open(t.Context(), podkit.Config{RootFS: r}); err == nil {
			v.Close()
			t.Fatal("invalid archive accepted")
		}
	}
	if _, e := snapshot.Decode([]byte("invalid")); e == nil {
		t.Fatal("invalid snapshot accepted")
	}
}
func TestMissingProgram(t *testing.T) {
	v := open(t, podkit.Config{})
	if _, e := v.Spawn(t.Context(), podkit.Command{Path: "/missing"}); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
}
func TestAlpineSMP(t *testing.T) {

	vm := open(t, podkit.Config{CPUs: 2, MemoryMiB: 256})
	result := shell(t, vm, "nproc")
	if result.ExitCode != 0 || string(result.Stdout) != "2\n" {
		t.Fatalf("%+v", result)
	}
}
func TestRootSurvivesReopen(t *testing.T) {
	for _, kind := range []string{"file", "directory"} {
		t.Run(kind, func(t *testing.T) {
			cfg := podkit.Config{MemoryMiB: 128}
			path := filepath.Join(t.TempDir(), "data")
			if kind == "file" {
				cfg.DataFile = path
			} else {
				cfg.DataDir = path
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			v := open(t, cfg)
			r := shell(t, v, "echo persistent > /etc/marker")
			if r.ExitCode != 0 {
				t.Fatal(string(r.Stderr))
			}
			if err := v.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := v.Close(); err != nil {
				t.Fatal(err)
			}
			r = shell(t, open(t, cfg), "cat /etc/marker")
			if string(r.Stdout) != "persistent\n" {
				t.Fatalf("%+v", r)
			}
		})
	}
}
func TestDirectoryMount(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "host"), []byte("from host"), 0600); err != nil {
		t.Fatal(err)
	}
	v := open(t, podkit.Config{MemoryMiB: 128, Mounts: []podkit.Mount{{HostPath: dir, GuestPath: "/work"}}})
	r := shell(t, v, "cat /work/host; printf guest >/work/result")
	if r.ExitCode != 0 || string(r.Stdout) != "from host" {
		t.Fatalf("%+v", r)
	}
	if b, e := os.ReadFile(filepath.Join(dir, "result")); e != nil || string(b) != "guest" {
		t.Fatalf("%s %v", b, e)
	}
}
func TestMachineSnapshot(t *testing.T) {
	cfg := podkit.Config{MemoryMiB: 128, Hostname: "build"}
	v := open(t, cfg)
	r := shell(t, v, "echo before >/tmp/state")
	if r.ExitCode != 0 {
		t.Fatal(string(r.Stderr))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	s, err := v.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err = s.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	cfg.Restore, err = snapshot.Decode(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Hostname = ""
	r = shell(t, open(t, cfg), "cat /tmp/state; uname -n")
	if r.ExitCode != 0 || string(r.Stdout) != "before\nbuild\n" {
		t.Fatalf("%+v", r)
	}
}

func TestHostCommand(t *testing.T) {
	v := open(t, podkit.Config{MemoryMiB: 128, Commands: map[string]hostcmd.Handler{
		"goupper": func(_ context.Context, c hostcmd.Invocation) (uint8, error) {
			b, err := io.ReadAll(c.Stdin)
			if err != nil {
				return 1, err
			}
			fmt.Fprintf(c.Stdout, "%s:%s", c.Args[0], bytes.ToUpper(b))
			return 12, nil
		},
	}})
	r := shell(t, v, "printf alpine | /run/host/bin/goupper hello")
	if string(r.Stdout) != "hello:ALPINE" || r.ExitCode != 12 {
		t.Fatalf("%+v", r)
	}
}

func TestSharedMemory(t *testing.T) {
	v := open(t, podkit.Config{MemoryMiB: 128})
	if r := shell(t, v, "test -d /dev/shm"); r.ExitCode != 0 {
		t.Fatal("missing shared memory")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	f, err := v.SHM.Create(ctx, "go-shm", 6, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Release(ctx)
	if _, err = f.WriteAt([]byte("alpine"), 0); err != nil {
		t.Fatal(err)
	}
	if r := shell(t, v, "cat /dev/shm/go-shm; printf guest! >/dev/shm/go-shm"); string(r.Stdout) != "alpine" || r.ExitCode != 0 {
		t.Fatalf("%+v", r)
	}
	if err = f.Refresh(ctx, true); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	if _, err = f.ReadAt(b, 0); err != nil || string(b) != "guest!" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestSetCommands(t *testing.T) {
	vm := open(t, podkit.Config{MemoryMiB: 128})
	handlers := map[string]hostcmd.Handler{"postboot": func(_ context.Context, c hostcmd.Invocation) (uint8, error) {
		_, e := io.WriteString(c.Stdout, "installed")
		return 0, e
	}}
	if e := vm.SetCommands(t.Context(), handlers); e != nil {
		t.Fatal(e)
	}
	if r := shell(t, vm, "/run/host/bin/postboot"); string(r.Stdout) != "installed" || r.ExitCode != 0 {
		t.Fatalf("%+v", r)
	}
	if e := vm.SetCommands(t.Context(), nil); e != nil {
		t.Fatal(e)
	}
	if r := shell(t, vm, "test ! -e /run/host/bin/postboot"); r.ExitCode != 0 {
		t.Fatal("command still linked in guest")
	}
}
func TestAttachRestoredTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	vm := open(t, podkit.Config{MemoryMiB: 128})
	p, err := vm.Spawn(ctx, podkit.Command{
		Path: "/bin/sh", Args: []string{"-c", "read line && echo received-$line && exit 6"},
		PTY: true, DetachID: "saved-shell", Cols: 91, Rows: 35,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	img, err := vm.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = vm.Close(); err != nil {
		t.Fatal(err)
	}
	restored := open(t, podkit.Config{Restore: img})
	list := restored.Sessions()
	if len(list) != 1 || list[0].ID != p.SessionID || list[0].Cols != 91 || list[0].Rows != 35 {
		t.Fatalf("saved terminal metadata %+v", list)
	}
	resumed, err := restored.Attach(ctx, p.SessionID, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	if _, err = io.WriteString(resumed.Stdin, "continued\n"); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(resumed.Stdout)
	exit, waitErr := resumed.Wait()
	if err != nil || waitErr != nil || exit.ExitCode != 6 || !bytes.Contains(out, []byte("received-continued")) {
		t.Fatalf("resumed terminal: %q exit=%+v read=%v wait=%v", out, exit, err, waitErr)
	}
}

func TestRejectStaleRootDisk(t *testing.T) {
	cfg := podkit.Config{DataFile: filepath.Join(t.TempDir(), "data.raw"), MemoryMiB: 128}
	vm := open(t, cfg)
	if r := shell(t, vm, "echo one >/etc/marker; sync"); r.ExitCode != 0 {
		t.Fatal(r)
	}
	image, e := vm.Snapshot(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	if r := shell(t, vm, "echo two >/etc/marker; sync"); r.ExitCode != 0 {
		t.Fatal(r)
	}
	if e = vm.Close(); e != nil {
		t.Fatal(e)
	}
	cfg.Restore = image
	bad, e := podkit.Open(t.Context(), cfg)
	if e == nil {
		bad.Close()
		t.Fatal("restored stale disk generation")
	}
}

func TestSessionWaitAndReplay(t *testing.T) {
	vm := open(t, podkit.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	p, err := vm.Spawn(ctx, podkit.Command{Path: "sh", Args: []string{"-c", "printf 'ready'; read line; stty size; echo received-$line; exit 6"}, DetachID: "replay", PTY: true})
	if err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, 5)
	if _, err = io.ReadFull(p.Stdout, prefix); err != nil || string(prefix) != "ready" {
		t.Fatalf("%q %v", prefix, err)
	}
	if err = p.Detach(); err != nil {
		t.Fatal(err)
	}
	if err = p.Resize(97, 31); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(p.Stdin, "continued"); err != nil {
		t.Fatal(err)
	}
	image, err := vm.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = vm.Close(); err != nil {
		t.Fatal(err)
	}
	restored := open(t, podkit.Config{Restore: image, Interpret: true})
	p, err = restored.Attach(ctx, "replay", 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(p.Stdin, "\r"); err != nil {
		t.Fatal(err)
	}
	x, err := p.Wait()
	out, stderr := p.Output()
	if err != nil || x.ExitCode != 6 || !bytes.Contains(out, []byte("31 97\r\nreceived-continued")) || !bytes.HasPrefix(out, []byte("continued\r\n")) {
		t.Fatalf("%+v %v %q %q", x, err, out, stderr)
	}
}
func TestSnapshotDuringCommand(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	vm := open(t, podkit.Config{Commands: map[string]hostcmd.Handler{"relay": func(ctx context.Context, c hostcmd.Invocation) (uint8, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return 1, ctx.Err()
		}
		_, e := io.Copy(c.Stdout, c.Stdin)
		return 0, e
	}}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p, err := vm.Spawn(ctx, podkit.Command{Path: "sh", Args: []string{"-c", "echo before >/tmp/in; relay </tmp/in >/tmp/out; cat /tmp/out; relay"}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err = vm.Snapshot(ctx); err == nil {
		t.Fatal("active callback snapshot accepted")
	}
	if err = vm.SetCommands(ctx, map[string]hostcmd.Handler{"relay": func(ctx context.Context, c hostcmd.Invocation) (uint8, error) {
		_, e := io.WriteString(c.Stdout, "after")
		return 0, e
	}}); err != nil {
		t.Fatal(err)
	}
	if err = vm.SetCommands(ctx, map[string]hostcmd.Handler{"bad/name": nil}); err == nil {
		t.Fatal("invalid registration accepted")
	}
	close(release)
	x, err := p.Wait()
	out, stderr := p.Output()
	if err != nil || x.ExitCode != 0 || string(out) != "before\nafter" {
		t.Fatalf("%+v %v %q %q", x, err, out, stderr)
	}
}
func TestCancelAndSignals(t *testing.T) {
	vm := open(t, podkit.Config{})
	ctx, cancel := context.WithCancel(t.Context())
	p, err := vm.Spawn(ctx, podkit.Command{Path: "cat"})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err = p.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	p, err = vm.Spawn(t.Context(), podkit.Command{Path: "sh", Args: []string{"-c", "trap 'echo trapped; exit 5' TERM; echo ready; read more"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(p.Stdout, make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	if err = p.Signal("TERM"); err != nil {
		t.Fatal(err)
	}
	end, err := p.Wait()
	out, stderr := p.Output()
	if err != nil || end.ExitCode != 5 || string(out) != "trapped\n" {
		t.Fatalf("%v %v %q %q", end, err, out, stderr)
	}
}
func TestHotMount(t *testing.T) {
	vm := open(t, podkit.Config{})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ro"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vm.Mount(t.Context(), podkit.Mount{HostPath: dir, GuestPath: "/mnt", ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if r := shell(t, vm, "cat /mnt/ro; echo changed >/mnt/ro"); r.ExitCode == 0 || string(r.Stdout) != "first" {
		t.Fatalf("%+v", r)
	}
	if err := vm.Unmount(t.Context(), "/mnt"); err != nil {
		t.Fatal(err)
	}
	if r := shell(t, vm, "test ! -e /mnt/ro"); r.ExitCode != 0 {
		t.Fatal(r)
	}
}

func TestPipesAndPaths(t *testing.T) {
	v := open(t, podkit.Config{})
	r := shell(t, v, "yes hello | head -n 2; seq 40000 | wc -l; mkdir -p /tmp/inner/dir; ln -s /tmp/inner/dir /tmp/link; echo ok >/tmp/inner/check; cat /tmp/link/../check")
	if r.ExitCode != 0 || string(r.Stdout) != "hello\nhello\n40000\nok\n" {
		t.Fatalf("%d %s %s", r.ExitCode, r.Stdout, r.Stderr)
	}
}

type snapshotDevice struct {
	key string
	err error
}

func (*snapshotDevice) Register(*device.Bus) error     { return nil }
func (*snapshotDevice) Close() error                   { return nil }
func (d *snapshotDevice) SnapshotKey() (string, error) { return d.key, d.err }

func TestSnapshotDeviceConfiguration(t *testing.T) {
	ctx := t.Context()
	d := &snapshotDevice{key: "a", err: errors.New("busy")}
	vm := open(t, podkit.Config{Devices: []podkit.Device{d}})
	if _, err := vm.Snapshot(ctx); !errors.Is(err, d.err) {
		t.Fatalf("snapshot with pending I/O: %v", err)
	}
	if r := shell(t, vm, "echo ready >/tmp/state"); r.ExitCode != 0 {
		t.Fatal(r)
	}
	d.err = nil
	img, err := vm.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg := podkit.Config{Restore: img, Devices: []podkit.Device{&snapshotDevice{key: "b"}}}
	if other, err := podkit.Open(ctx, cfg); err == nil {
		other.Close()
		t.Fatal("restored with a different device")
	}
	cfg.Devices = []podkit.Device{&snapshotDevice{key: "a"}}
	if r := shell(t, open(t, cfg), "cat /tmp/state"); string(r.Stdout) != "ready\n" {
		t.Fatal(r)
	}
}

func TestCallerOwnedDisk(t *testing.T) {
	d, err := disk.CreateFile(filepath.Join(t.TempDir(), "data"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cfg := podkit.Config{Disks: []disk.Device{d}}
	vm := open(t, cfg)
	r := shell(t, vm, "printf sector >/dev/vda && head -c 6 /dev/vda")
	if r.ExitCode != 0 || string(r.Stdout) != "sector" {
		t.Fatalf("exit %d %s %s", r.ExitCode, r.Stdout, r.Stderr)
	}
	if err := vm.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	cfg.Restore, err = vm.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = d.WriteAt([]byte("edited"), 0); err != nil {
		t.Fatal(err)
	}
	if other, err := podkit.Open(t.Context(), cfg); err == nil {
		other.Close()
		t.Fatal("restored with a modified disk")
	}
}
