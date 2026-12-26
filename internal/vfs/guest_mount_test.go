package vfs

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

func TestGuestMounts(t *testing.T) {
	f := New()
	defer f.Close()
	for _, name := range []string{"/tmp", "/mnt", "/alias"} {
		check(t, f.Mkdir(name, 0755))
	}
	check(t, f.WriteFile("/mnt/old", []byte("covered"), 0600))
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/mnt", Mode: 0750, Size: 8}))
	if _, err := f.Lookup("/mnt/old", true); !errors.Is(err, syscall.ENOENT) {
		t.Fatal(err)
	}
	check(t, f.WriteFile("/mnt/new", []byte("new"), 0600))
	if err := f.WriteFile("/mnt/limit", []byte("exceeds"), 0600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	check(t, f.MountGuest(GuestMount{Type: "bind", Source: "/mnt", Target: "/alias"}))
	n, err := f.Open("/alias/new", 2, 0)
	check(t, err)
	if n.Path() != "/alias/new" {
		t.Fatal(n.Path())
	}
	if _, err = n.WriteAt([]byte("data"), 0); err != nil {
		t.Fatal(err)
	}
	if err = f.UnmountGuest("/alias", false); !errors.Is(err, syscall.EBUSY) {
		t.Fatal(err)
	}
	check(t, n.Close())
	if _, err = f.ResolveAt("/", "/", "alias/new", true, NoXDev); !errors.Is(err, syscall.EXDEV) {
		t.Fatal(err)
	}
	if p, err := f.ResolveAt("/", "/alias", "new", true, NoXDev); err != nil || p != "/alias/new" {
		t.Fatal(p, err)
	}
	if p, err := f.ResolveAt("/", "/alias", "../tmp", true, 0); err != nil || p != "/tmp" {
		t.Fatal(p, err)
	}
	check(t, f.UpdateGuest("/alias", 1, 0, false))
	if err = f.WriteFile("/alias/new", []byte("ro"), 0600); !errors.Is(err, syscall.EROFS) {
		t.Fatal(err)
	}
	img, err := f.Snapshot()
	check(t, err)
	r, err := Restore(img)
	check(t, err)
	defer r.Close()
	check(t, r.UnmountGuest("/mnt", false))
	if b, err := r.ReadFile("/mnt/old"); err != nil || string(b) != "covered" {
		t.Fatal(string(b), err)
	}
	if b, err := r.ReadFile("/alias/new"); err != nil || string(b) != "data" {
		t.Fatal(string(b), err)
	}
	check(t, r.UnmountGuest("/alias", false))
}

func TestTemporaryMountDisk(t *testing.T) {
	file := filepath.Join(t.TempDir(), "disk")
	f := New()
	check(t, f.Persist(file, ""))
	check(t, f.Mkdir("/mnt", 0755))
	check(t, f.WriteFile("/mnt/old", nil, 0600))
	check(t, f.MountGuest(GuestMount{Type: "tmpfs", Target: "/mnt", Mode: 01777}))
	check(t, f.WriteFile("/mnt/transient", []byte("gone"), 0600))
	check(t, f.Close())
	r := New()
	defer r.Close()
	check(t, r.Persist(file, ""))
	if _, err := r.Lookup("/mnt/old", true); err != nil {
		t.Fatal(err)
	}
	if len(r.GuestMounts()) != 0 || len(r.files) != 3 {
		t.Fatalf("temporary files on disk: %v", r.files)
	}
}
