package vfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestExportOverlayAndLinks(t *testing.T) {
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/work", 0750))
	check(t, f.WriteFile("/work/program", []byte("base"), 0755))
	check(t, f.Link("/work/program", "/hard"))
	check(t, f.Symlink("work/program", "/soft"))
	n, err := f.Lookup("/hard", true)
	check(t, err)
	check(t, n.Chown(22, 33))
	host := t.TempDir()
	check(t, os.WriteFile(filepath.Join(host, "secret"), []byte("hide"), 0600))
	check(t, f.Mount(host, "/mnt", true))
	var first, second bytes.Buffer
	check(t, f.WriteTar(&first))
	check(t, f.WriteTar(&second))
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("archive order changed")
	}
	g, err := Load(&first)
	check(t, err)
	defer g.Close()
	n, err = g.Lookup("/work/program", true)
	check(t, err)
	if info := n.Stat(); info.UID != 22 || info.GID != 33 || info.Mode&0777 != 0755 || info.Nlink != 2 {
		t.Fatalf("lost metadata: %+v", info)
	}
	_, err = n.WriteAt([]byte("new"), 1)
	check(t, err)
	checkFile(t, g, "/soft", "bnew")
	checkFile(t, g, "/hard", "bnew")
	if _, err = g.Lookup("/mnt/secret", true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("leaked mount: %v", err)
	}
	second.Reset()
	check(t, g.WriteTar(&second))
	h, err := Load(&second)
	check(t, err)
	defer h.Close()
	checkFile(t, h, "/hard", "bnew")
}

func TestNamedVolumeLifecycle(t *testing.T) {
	dir := t.TempDir()
	f := New()
	defer f.Close()
	check(t, f.MkdirAll("/data", 0755))
	check(t, f.WriteFile("/data/seed", []byte("from image"), 0644))
	check(t, f.MountVolume(dir, "/data", false, false))
	checkFile(t, f, "/data/seed", "from image")
	n, err := f.Lookup("/data/seed", true)
	check(t, err)
	check(t, n.Chown(321, 456))
	check(t, f.Rename("/data/seed", "/data/result"))
	check(t, f.Unmount("/data"))
	checkFile(t, f, "/data/seed", "from image")
	check(t, f.MountVolume(dir, "/data", true, false))
	checkFile(t, f, "/data/result", "from image")
	if _, err = f.Lookup("/data/seed", true); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("volume was seeded twice")
	}
	n, err = f.Lookup("/data/result", true)
	check(t, err)
	if info := n.Stat(); info.UID != 321 || info.GID != 456 {
		t.Fatalf("changed owner: %+v", info)
	}
	if err := f.WriteFile("/data/other", nil, 0644); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("wrote to read-only volume: %v", err)
	}
	check(t, f.Unmount("/data"))
	check(t, f.MountVolume(t.TempDir(), "/data", false, true))
	if _, err := f.Lookup("/data/seed", true); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("nocopy ignored")
	}
}

func TestVolumeCreatorIDs(t *testing.T) {
	dir := t.TempDir()
	f := New()
	defer f.Close()
	check(t, f.MountVolume(dir, "/data", false, false))
	check(t, f.MkdirAs("/data/db", 0750, 100, 200))
	for _, uid := range []uint32{100, 101} {
		n, err := f.OpenAs("/data/db/file", oCreate|2, 0640, uid, 200)
		check(t, err)
		check(t, n.Close())
	}
	check(t, f.Unmount("/data"))
	check(t, f.MountVolume(dir, "/data", true, false))
	for _, path := range []string{"/data/db", "/data/db/file"} {
		n, err := f.Lookup(path, true)
		check(t, err)
		if info := n.Stat(); info.UID != 100 || info.GID != 200 {
			t.Fatalf("%s: unexpected owner %+v", path, info)
		}
	}
}
