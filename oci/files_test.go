package oci

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestFileView(t *testing.T) {
	ctx := t.Context()
	opts := Options{Home: storage.Home(t.TempDir()), Pull: PullNever}
	ref := "local/view"
	img, err := Import(ctx, foreignTar(t, layerRecord{"base", tar.TypeReg, "base"}, layerRecord{"partial", tar.TypeReg, "base"}), ref, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.PinnedDigest = img.Digest()
	img.Close()
	read := func(view *podkit.FileView, name, want string) {
		t.Helper()
		data, err := view.Files.ReadFile(ctx, name)
		if err != nil || string(data) != want {
			t.Fatalf("%s: %q %v", name, data, err)
		}
	}
	view, err := OpenFiles(ctx, ref, opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	read(view, "/base", "base")
	if err = view.Close(); err != nil {
		t.Fatal(err)
	}
	opts.Name = "offline"
	cfg := podkit.Config{Volumes: []podkit.Volume{{Dir: opts.Home.Path("vol"), GuestPath: "/vol", SizeBytes: new(int64(10))}}}
	vm, _, err := Open(ctx, ref, opts, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if active, err := OpenFiles(ctx, "", opts, cfg); err == nil {
		active.Close()
		t.Fatal("view acquired while running")
	}
	for path, data := range map[string]string{"/base": "changed", "/vol/from-volume": "volume"} {
		if err := vm.Files.WriteFile(ctx, path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	partial, err := vm.Files.OpenFile(ctx, "/partial", os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := partial.WriteAt([]byte("y"), 2); err != nil {
		t.Fatal(err)
	}
	partial.Close()
	file, err := vm.Files.OpenFile(ctx, "/sparse", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	const off = 64<<20 - 2
	if _, err := file.WriteAt([]byte("data"), off); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	type signature struct {
		mtime int64
		sum   [32]byte
	}
	state := func() map[string]signature {
		out := map[string]signature{}
		err := filepath.WalkDir(string(opts.Home), func(name string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			st, err := e.Info()
			if err != nil {
				return err
			}
			buf, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			out[name] = signature{st.ModTime().UnixNano(), sha256.Sum256(buf)}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := state()
	view, err = OpenFiles(ctx, "", opts, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	if active, _, err := Open(ctx, "", opts, cfg); err == nil {
		active.Close()
		t.Fatal("opened a disk with a live reader")
	}
	if info, err := InspectContainer(opts.Home, opts.Name); err != nil || info.Running {
		t.Fatalf("view must not report a running VM: %v %v", info, err)
	}
	if err := RenameContainer(opts.Home, opts.Name, "other"); err == nil {
		t.Fatal("renamed a disk with a live reader")
	}
	if err := RemoveContainer(opts.Home, opts.Name); err == nil {
		t.Fatal("removed a disk with a live reader")
	}
	read(view, "/partial", "baye")
	read(view, "/base", "changed")
	read(view, "/vol/from-volume", "volume")
	f, err := view.Files.Open(ctx, "/sparse")
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	if _, err = f.ReadAt(b[:], off-2); err != nil || !bytes.Equal(b[:], []byte{0, 0, 'd', 'a', 't', 'a'}) {
		t.Fatalf("sparse: %q %v", b, err)
	}
	if _, err = f.Write([]byte("denied")); !errors.Is(err, syscall.EROFS) {
		t.Fatal(err)
	}
	if _, err = view.Files.OpenFile(ctx, "/base", os.O_TRUNC, 0); !errors.Is(err, syscall.EROFS) {
		t.Fatal(err)
	}
	if err = view.Files.RemoveAll(ctx, "/vol/from-volume"); !errors.Is(err, syscall.EROFS) {
		t.Fatal(err)
	}
	if err = view.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Read(b[:]); !errors.Is(err, fs.ErrClosed) {
		t.Fatal(err)
	}
	if !maps.Equal(before, state()) {
		t.Fatal("read-only view changed persisted data")
	}
	vm, _, err = Open(ctx, "", opts, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = vm.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileViewExtentIsolation(t *testing.T) {
	ctx := t.Context()
	opts := Options{Home: storage.Home(t.TempDir()), Pull: PullNever}
	img, err := Import(ctx, foreignTar(t, layerRecord{"base", tar.TypeReg, "base"}), "local/view", opts)
	if err != nil {
		t.Fatal(err)
	}
	img.Close()
	opts.Name = "isolation"
	vm, _, err := Open(ctx, "local/view", opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err = vm.Files.WriteFile(ctx, "/small", []byte("s"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = vm.Files.WriteFile(ctx, "/other", make([]byte, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	if err = vm.Close(); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(opts.Home.Path("containers"), opts.Name, "*.extent"))
	if err != nil || len(matches) != 2 {
		t.Fatalf("extents: %v %v", matches, err)
	}
	for _, name := range matches {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > 8192 {
			b[3] ^= 0x80 // An unverified offset would turn actual data into a hole.
			if err := os.WriteFile(name, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	view, err := OpenFiles(ctx, "", opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	if _, err := view.Files.ReadDir(ctx, "/"); err != nil {
		t.Fatal(err)
	}
	if b, err := view.Files.ReadFile(ctx, "/small"); err != nil || string(b) != "s" {
		t.Fatalf("%q: %v", b, err)
	}
	if _, err := view.Files.ReadFile(ctx, "/other"); err == nil {
		t.Fatal("corrupt offset returned as a hole")
	}
}
