package vfs

import (
	"bytes"
	"os"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func TestAlpine(t *testing.T) {
	name, err := testguest.Path()
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, err := Load(r)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, p := range []string{"/bin/sh", "/bin/busybox", "/lib/ld-musl-aarch64.so.1", "/usr/bin/sort"} {
		b, err := f.ReadFile(p)
		if err != nil || !bytes.HasPrefix(b, []byte("\x7fELF")) {
			t.Fatalf("%s: %v", p, err)
		}
	}
}
