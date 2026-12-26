package vfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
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
