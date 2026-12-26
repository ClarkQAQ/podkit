package oci

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/ClarkQAQ/podkit/storage/snapshot"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func (r *pullRegistry) alpineImage(t *testing.T, version string) v1.Descriptor {
	t.Helper()
	raw, err := io.ReadAll(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	diffID, _, err := v1.SHA256(gz)
	if err := errors.Join(err, gz.Close()); err != nil {
		t.Fatal(err)
	}
	base := r.add(t, types.OCILayer, raw)
	top := r.version(t, version)
	cfg := r.add(t, types.OCIConfigJSON, v1.ConfigFile{
		OS: "linux", Architecture: "arm64",
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{diffID, top.Digest}},
		Config: v1.Config{
			Entrypoint: []string{"/bin/sh", "-c"},
			Cmd:        []string{`echo "$VERSION $(cat /version) $PWD $(id -u):$(id -g)"; cat; echo diag >&2; exit 7`},
			Env:        []string{"VERSION=" + version}, User: "12345:4567", WorkingDir: "/tmp",
		},
	})
	return r.add(t, types.OCIManifestSchema1, v1.Manifest{
		SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: cfg, Layers: []v1.Descriptor{base, top},
	})
}

func TestNamedContainer(t *testing.T) {
	r := newPullRegistry(t)
	home := storage.Home(t.TempDir())
	ref := r.ref.Name()
	ctx := t.Context()
	a := r.alpineImage(t, "A")
	r.tag(a)
	opts := Options{Home: home, Name: "first"}
	open := func(o Options) (*podkit.VM, podkit.Command) {
		t.Helper()
		vm, cmd, err := Open(ctx, ref, o, podkit.Config{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := vm.Close(); err != nil {
				t.Error(err)
			}
		})
		return vm, cmd
	}
	vm, cmd := open(opts)
	got, err := vm.Exec(ctx, cmd, []byte("input"))
	if err != nil || got.ExitCode != 7 || string(got.Stdout) != "A A /tmp 12345:4567\ninput" || string(got.Stderr) != "diag\n" {
		t.Fatalf("image command: %+v, %v", got, err)
	}
	if _, _, err := Open(ctx, ref, opts, podkit.Config{}); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("concurrent open: %v", err)
	}
	cmd.User, cmd.Args = "nobody:root", []string{"-c", "id -g; echo saved >marker"}
	got, err = vm.Exec(ctx, cmd, nil)
	if err != nil || got.ExitCode != 0 || string(got.Stdout) != "0\n" {
		t.Fatalf("named group: %+v, %v", got, err)
	}
	cmd.User = "missing-user"
	if _, err := vm.Spawn(ctx, cmd); err == nil || !strings.Contains(err.Error(), cmd.User) {
		t.Fatalf("missing user: %v", err)
	}
	cmd.User, cmd.Dir = "root", "/not-here"
	if _, err := vm.Spawn(ctx, cmd); err == nil || !strings.Contains(err.Error(), cmd.Dir) {
		t.Fatalf("missing directory: %v", err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}

	run := func(o Options, script, want string) {
		t.Helper()
		o.Args = []string{script}
		vm, cmd := open(o)
		got, err := vm.Exec(ctx, cmd, nil)
		if err != nil || got.ExitCode != 0 || string(got.Stdout) != want {
			t.Fatalf("%s: stdout=%q stderr=%q exit=%d err=%v", o.Name, got.Stdout, got.Stderr, got.ExitCode, err)
		}
		if err := vm.Close(); err != nil {
			t.Fatal(err)
		}
	}
	r.tag(r.alpineImage(t, "B"))
	run(Options{Home: home, Name: "second", Pull: PullAlways}, `test ! -e marker && echo "$VERSION $(cat /version)"`, "B B\n")
	checkOld := func(policy PullPolicy) {
		t.Helper()
		run(Options{Home: home, Name: opts.Name, Pull: policy}, `echo "$VERSION $(cat /version) $(cat marker)"`, "A A saved\n")
	}
	n := r.requests.Load()
	checkOld("")
	checkOld(PullNever)
	if _, _, err := Open(ctx, r.ref.Context().Tag("other").Name(), opts, podkit.Config{}); err == nil || !strings.Contains(err.Error(), a.Digest.String()) {
		t.Fatalf("conflicting name: %v", err)
	}
	if r.requests.Load() != n {
		t.Fatal("unexpected registry request for a bound name")
	}
	checkOld(PullAlways)
	if r.requests.Load() == n {
		t.Fatal("always did not refresh the pinned manifest")
	}
	if err := os.RemoveAll(home.Path("oci")); err != nil {
		t.Fatal(err)
	}
	n = r.requests.Load()
	opts.Pull = PullNever
	if _, _, err := Open(ctx, ref, opts, podkit.Config{}); !errors.Is(err, os.ErrNotExist) || r.requests.Load() != n {
		t.Fatalf("offline miss: %v", err)
	}
	h, _ := r.objects.LoadAndDelete(a.Digest.String())
	opts.Pull = PullMissing
	if _, _, err := Open(ctx, ref, opts, podkit.Config{}); err == nil || !strings.Contains(err.Error(), a.Digest.String()) {
		t.Fatalf("unavailable pinned manifest: %v", err)
	}
	r.objects.Store(a.Digest.String(), h)
	checkOld(PullMissing)
}

func TestConcurrentBinding(t *testing.T) {
	r := newPullRegistry(t)
	home := storage.Home(t.TempDir())
	cache, dir := home.Path("oci"), home.Path("containers/demo")
	d, _ := r.manifest(t, "linux", "arm64", "A")
	r.tag(d)
	checkPull(t, cache, r.ref, PullMissing, d, "A")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			img, err := namedImage(t.Context(), cache, dir, r.ref, Options{Pull: PullNever})
			if err != nil || img.digest != d.Digest.String() {
				t.Errorf("concurrent binding: %v, %v", img, err)
			}
		})
	}
	wg.Wait()
	// A binding published before a crash can still create its first disk.
	opts := Options{Home: home, Name: "demo", Pull: PullNever}
	vm, _, err := Open(t.Context(), r.ref.Name(), opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "image.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(t.Context(), r.ref.Name(), opts, podkit.Config{}); err == nil || !strings.Contains(err.Error(), "no image binding") {
		t.Fatalf("rebound orphaned disk: %v", err)
	}
}

func TestOpenInputs(t *testing.T) {
	r := newPullRegistry(t)
	for _, tc := range []struct {
		opts Options
		cfg  podkit.Config
	}{
		{Options{Name: "../demo"}, podkit.Config{}},
		{Options{Name: "demo"}, podkit.Config{Hostname: strings.Repeat("a", 65)}},
		{Options{}, podkit.Config{Hostname: "a\x00b"}},
		{Options{Pull: "bad"}, podkit.Config{}},
		{Options{Name: "demo"}, podkit.Config{DataFile: "disk"}},
		{Options{Name: "demo"}, podkit.Config{DataDir: "data"}},
		{Options{}, podkit.Config{DataFile: "disk", DataDir: "data"}},
		{Options{}, podkit.Config{RootFS: bytes.NewReader(nil)}},
		{Options{}, podkit.Config{Restore: new(snapshot.Image)}},
	} {
		tc.opts.Home = storage.Home(t.TempDir())
		if _, _, err := Open(t.Context(), r.ref.Name(), tc.opts, tc.cfg); err == nil || r.requests.Load() != 0 {
			t.Fatalf("invalid options: %+v, %v", tc, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := Open(ctx, r.ref.Name(), Options{}, podkit.Config{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
