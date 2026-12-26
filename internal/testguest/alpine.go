// Package testguest supplies the pinned Alpine fixture for tests and development tools.
package testguest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const (
	timeout  = 2 * time.Minute
	filename = "alpine-minirootfs-3.24.4-aarch64.tar.gz"
	source   = "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/" + filename
	SHA256   = "4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de"
)

type archive struct {
	path string
	data []byte
}

var alpine = sync.OnceValues(load)

func Path() (string, error) {
	a, err := alpine()
	return a.path, err
}

func Reader() (*bytes.Reader, error) {
	a, err := alpine()
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(a.data), nil
}

func Open(t testing.TB) *bytes.Reader {
	t.Helper()
	r, err := Reader()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func load() (archive, error) {
	if env := os.Getenv("PODKIT_TEST_ROOTFS"); env != "" {
		path, err := filepath.Abs(env)
		if err != nil {
			return archive{}, err
		}
		a, err := read(path)
		if err != nil {
			return archive{}, fmt.Errorf("PODKIT_TEST_ROOTFS: %w", err)
		}
		return a, nil
	}
	dir, err := os.UserCacheDir()
	var a archive
	if err == nil {
		a, err = cached(filepath.Join(dir, "podkit", "tests", filename), source)
	}
	if err != nil {
		return archive{}, fmt.Errorf("%w (set PODKIT_TEST_ROOTFS to a local copy of %s)", err, filename)
	}
	return a, nil
}

func read(path string) (archive, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return archive{}, err
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(data)); sum != SHA256 {
		return archive{}, fmt.Errorf("%s: SHA256 %s, want %s", path, sum, SHA256)
	}
	return archive{path, data}, nil
}

func cached(path, url string) (archive, error) {
	if a, err := read(path); !errors.Is(err, os.ErrNotExist) {
		return a, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return archive{}, err
	}
	// Share one download across concurrent go test binaries. An interrupted
	// process can leave a stale lock, but never publish a partial archive.
	lock := path + ".lock"
	for {
		err := os.Mkdir(lock, 0700)
		if err == nil {
			defer os.Remove(lock)
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return archive{}, err
		}
		if st, err := os.Stat(lock); err == nil && time.Since(st.ModTime()) > timeout {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if a, err := read(path); !errors.Is(err, os.ErrNotExist) {
		return a, err
	}
	if err := download(path, url); err != nil {
		return archive{}, err
	}
	return read(path)
}

func download(dst, url string) error {
	client := http.Client{Timeout: timeout}
	res, err := client.Get(url)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, res.Status)
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, sum), res.Body)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if fmt.Sprintf("%x", sum.Sum(nil)) != SHA256 {
		return fmt.Errorf("%s: SHA256 mismatch", url)
	}
	return os.Rename(f.Name(), dst)
}
