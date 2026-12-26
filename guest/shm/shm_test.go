package shm

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestFileSharing(t *testing.T) {
	ctx := t.Context()
	f := vfs.New()
	defer f.Close()
	d := New(f)
	defer d.Close()
	h, err := d.Create(ctx, "/shared", 6, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.WriteAt([]byte("alpine"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err = h.WriteAt([]byte("x"), 6); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	if b, err := f.ReadFile("/dev/shm/shared"); err != nil || string(b) != "alpine" {
		t.Fatal(string(b), err)
	}
	if err = f.WriteFile("/dev/shm/shared", []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	if stale, err := h.Stale(ctx); !stale || err != nil {
		t.Fatal(stale, err)
	}
	if err = h.Refresh(ctx, false); err != nil {
		t.Fatal(err)
	}
	if i, err := h.Info(); err != nil || i.Size != 5 || i.Generation != 2 || i.Pages != 1 {
		t.Fatal(i, err)
	}
	if err = f.Remove("/dev/shm/shared", false); err != nil {
		t.Fatal(err)
	}
	handles, err := d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r, err := vfs.Restore(snap)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d2 := New(r)
	defer d2.Close()
	if err := d2.Restore(handles); err != nil {
		t.Fatal(err)
	}
	h2, err := d2.OpenID(h.ID)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	if n, err := h2.ReadAt(b, 0); n != 5 || err != io.EOF || string(b[:5]) != "hello" {
		t.Fatal(n, err, b)
	}
	if err = h2.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.Info(); !errors.Is(err, fs.ErrClosed) {
		t.Fatal(err)
	}
}
func TestOpenGuestFile(t *testing.T) {
	f := vfs.New()
	d := New(f)
	defer d.Close()
	if err := f.MkdirAll("/dev/shm", 01777); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFile("/dev/shm/guest", []byte("input"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := d.Open(t.Context(), "guest")
	if err != nil {
		t.Fatal(err)
	}
	if i, err := h.Info(); err != nil || !i.Guest || !i.Writable {
		t.Fatal(i, err)
	}
	if _, err = h.WriteAt([]byte("o"), 0); err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadFile("/dev/shm/guest"); err != nil || string(b) != "onput" {
		t.Fatal(string(b), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = d.Open(ctx, "guest"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
