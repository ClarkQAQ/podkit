package vfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func openDemand(t *testing.T, dir string) *FS {
	t.Helper()
	f := New()
	check(t, f.OpenDisk(t.Context(), "", dir, "", true))
	return f
}

func TestDemandDiskWrites(t *testing.T) {
	dir := t.TempDir()
	f := openDemand(t, dir)
	const size = 2*extentSize + 17
	const charge = 2*extentSize + pageSize
	check(t, f.SetRootFSSize(new(int64(2*charge))))
	data := bytes.Repeat([]byte{'a'}, size)
	check(t, f.WriteFile("/a", data, 0600))
	check(t, f.WriteFile("/b", data, 0600))
	check(t, f.Close())
	f = openDemand(t, dir)
	inode := f.files["/a"]
	if inode.extents == nil || len(inode.pages) != 0 {
		t.Fatal("eagerly loaded disk")
	}
	if used, _, _, _ := f.StorageUsage(); used != 2*charge {
		t.Fatal("unloaded quota", used)
	}
	n, err := f.Open("/a", 2, 0)
	check(t, err)
	var p [1]byte
	_, err = n.ReadAt(p[:], extentSize+7)
	check(t, err)
	if p[0] != 'a' || len(inode.pages) != 0 {
		t.Fatal("read retained a dirty extent")
	}
	refs := f.disk.current.byInode[inode.Ino]
	_, err = n.WriteAt([]byte("b"), extentSize+7)
	check(t, err)
	check(t, f.Sync())
	after := f.disk.current.byInode[inode.Ino]
	if len(after) != 3 || after[0] != refs[0] || after[1] == refs[1] || after[2] != refs[2] || len(inode.pages) != extentSize/pageSize {
		t.Fatal("rewrote an untouched extent")
	}
	page, err := n.SharedPage(0)
	check(t, err)
	page[0] = 'c'
	check(t, f.Sync())
	check(t, f.Close())
	f = openDemand(t, dir)
	untouched, err := f.ReadFile("/b")
	check(t, err)
	if !bytes.Equal(untouched, data) {
		t.Fatal("cross-file extent alias")
	}
	data[extentSize+7], data[0] = 'b', 'c'
	snap, err := f.Snapshot()
	check(t, err)
	restored, err := Restore(snap)
	check(t, err)
	got, err := restored.ReadFile("/a")
	check(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("incomplete snapshot")
	}
	check(t, restored.Close())
	check(t, f.Close())
	f = openDemand(t, dir)
	n, err = f.Open("/a", 2, 0)
	check(t, err)
	check(t, n.Truncate(extentSize+8))
	check(t, n.Truncate(size))
	clear(data[extentSize+8:])
	check(t, f.Close())
	f = openDemand(t, dir)
	defer f.Close()
	got, err = f.ReadFile("/a")
	check(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("truncated bytes reappeared")
	}
}

func TestDemandDiskUnlink(t *testing.T) {
	dir := t.TempDir()
	f := openDemand(t, dir)
	check(t, f.WriteFile("/old", []byte("durable"), 0600))
	check(t, f.Close())
	f = openDemand(t, dir)
	defer f.Close()
	n, err := f.Open("/old", 0, 0)
	check(t, err)
	check(t, f.Remove("/old", false))
	check(t, f.Sync())
	var result [7]byte
	_, err = n.ReadAt(result[:], 0)
	check(t, err)
	if string(result[:]) != "durable" {
		t.Fatal(result)
	}
}

func TestDemandDiskFailure(t *testing.T) {
	dir := t.TempDir()
	f := openDemand(t, dir)
	check(t, f.WriteFile("/broken", []byte("ok"), 0600))
	check(t, f.Close())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := New().OpenDisk(ctx, "", dir, "", true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	chunks, err := filepath.Glob(filepath.Join(dir, "*.extent"))
	check(t, err)
	if len(chunks) != 1 {
		t.Fatal(chunks)
	}
	original, err := os.ReadFile(chunks[0])
	check(t, err)
	damaged := bytes.Clone(original)
	damaged[3] ^= 0x80
	check(t, os.WriteFile(chunks[0], damaged, 0600))
	f = openDemand(t, dir)
	n, err := f.Open("/broken", 2, 0)
	check(t, err)
	if _, err := f.ReadFile("/broken"); err == nil {
		t.Fatal("accepted corrupt read")
	}
	if _, err := n.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("silently overwrote unreadable data")
	}
	if _, err := f.Snapshot(); err == nil {
		t.Fatal("archived incomplete data")
	}
	check(t, f.Close())
	check(t, os.WriteFile(chunks[0], original, 0600))
	f = openDemand(t, dir)
	defer f.Close()
	checkFile(t, f, "/broken", "ok")
}
