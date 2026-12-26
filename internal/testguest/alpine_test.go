package testguest

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), arm64.filename())
	t.Setenv("PODKIT_TEST_ROOTFS", path)
	if _, err := arm64.load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing override: %v", err)
	}
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := arm64.load(); err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("invalid override: %v", err)
	}
}

func TestDownload(t *testing.T) {
	root := Open(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			fmt.Fprint(w, "truncated")
			return
		}
		io.Copy(w, io.NewSectionReader(root, 0, root.Size()))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "cache", arm64.filename())
	if _, err := arm64.cached(path, server.URL); err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("invalid download: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unverified file published: %v", err)
	}
	results := make(chan error, 4)
	for range cap(results) {
		go func() {
			_, err := arm64.cached(path, server.URL)
			results <- err
		}()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d downloads, want 2", n)
	}
}

func TestPlatformFixtures(t *testing.T) {
	if _, err := PathFor("windows/amd64"); err == nil {
		t.Fatal("unknown platform accepted")
	}
	for _, f := range []fixture{arm64, amd64} {
		platform := "arm64"
		if f == amd64 {
			platform = "amd64"
		}
		a := RootFSFor(t, "linux/"+platform)
		if _, err := a.ReadByte(); err != nil {
			t.Fatal(err)
		}
		b := RootFSFor(t, platform)
		if b.Len() != a.Len()+1 {
			t.Fatal("readers share an offset")
		}
		path, err := PathFor(platform)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.read(path); err != nil {
			t.Fatal(err)
		}
	}
}
