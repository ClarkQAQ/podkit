package vfs

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestBuildOverlay(t *testing.T) {
	f := testRoot(t, "abcdef")
	cleanup, err := f.TemporarySetup(func() error {
		if err := f.MkdirAll("/run/host/bin", 0755); err != nil {
			return err
		}
		return f.Mknod("/run/placeholder", 0020666)
	})
	check(t, err)
	check(t, f.WriteFile("/run/result", []byte("kept"), 0600))
	n, err := f.Open("/hard", 2, 0)
	check(t, err)
	_, err = n.WriteAt([]byte("X"), 1)
	check(t, err)
	check(t, f.Close())
	cleanup()
	var checkpoint bytes.Buffer
	check(t, f.WriteOverlay(&checkpoint))
	if err := testRoot(t, "other").ApplyOverlay(bytes.NewReader(checkpoint.Bytes())); err == nil {
		t.Fatal("accepted a different base")
	}
	for range 2 {
		next := testRoot(t, "abcdef")
		check(t, next.ApplyOverlay(bytes.NewReader(checkpoint.Bytes())))
		checkFile(t, next, "/bin/file", "aXcdef")
		checkFile(t, next, "/run/result", "kept")
		for _, path := range []string{"/run/host", "/run/placeholder"} {
			if _, err := next.Lookup(path, false); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary node %s: %v", path, err)
			}
		}
		check(t, next.WriteFile("/hard", []byte("new"), 0644))
		check(t, next.Close())
	}
}
