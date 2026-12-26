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
	timeout     = 2 * time.Minute
	SHA256      = "4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de"
	SHA256AMD64 = "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
)

type archive struct {
	path string
	data []byte
}

type fixture struct {
	arch, env, sha256 string
}

var (
	arm64     = fixture{"aarch64", "PODKIT_TEST_ROOTFS", SHA256}
	amd64     = fixture{"x86_64", "PODKIT_TEST_ROOTFS_AMD64", SHA256AMD64}
	loadARM64 = sync.OnceValues(arm64.load)
	loadAMD64 = sync.OnceValues(amd64.load)
)

func loadFor(platform string) (archive, error) {
	switch platform {
	case "linux/arm64", "arm64":
		return loadARM64()
	case "linux/amd64", "amd64":
		return loadAMD64()
	}
	return archive{}, fmt.Errorf("unsupported test platform %q", platform)
}

func Path() (string, error)          { return PathFor("arm64") }
func Reader() (*bytes.Reader, error) { return ReaderFor("arm64") }

func PathFor(platform string) (string, error) {
	a, err := loadFor(platform)
	return a.path, err
}

func ReaderFor(platform string) (*bytes.Reader, error) {
	a, err := loadFor(platform)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(a.data), nil
}

func Open(t testing.TB) *bytes.Reader {
	t.Helper()
	return RootFSFor(t, "arm64")
}

func RootFSFor(t testing.TB, platform string) *bytes.Reader {
	t.Helper()
	r, err := ReaderFor(platform)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f fixture) filename() string {
	return "alpine-minirootfs-3.24.4-" + f.arch + ".tar.gz"
}

func (f fixture) load() (archive, error) {
	if env := os.Getenv(f.env); env != "" {
		path, err := filepath.Abs(env)
		if err != nil {
			return archive{}, err
		}
		a, err := f.read(path)
		if err != nil {
			return archive{}, fmt.Errorf("%s: %w", f.env, err)
		}
		return a, nil
	}
	filename := f.filename()
	source := "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/" + f.arch + "/" + filename
	dir, err := os.UserCacheDir()
	var a archive
	if err == nil {
		a, err = f.cached(filepath.Join(dir, "podkit", "tests", filename), source)
	}
	if err != nil {
		return archive{}, fmt.Errorf("%w (set %s to a local copy of %s)", err, f.env, filename)
	}
	return a, nil
}

func (f fixture) read(path string) (archive, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return archive{}, err
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(data)); sum != f.sha256 {
		return archive{}, fmt.Errorf("%s: SHA256 %s, want %s", path, sum, f.sha256)
	}
	return archive{path, data}, nil
}

func (f fixture) cached(path, url string) (archive, error) {
	if a, err := f.read(path); !errors.Is(err, os.ErrNotExist) {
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
	if a, err := f.read(path); !errors.Is(err, os.ErrNotExist) {
		return a, err
	}
	if err := download(path, url, f.sha256); err != nil {
		return archive{}, err
	}
	return f.read(path)
}

func download(dst, url, checksum string) error {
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
	if fmt.Sprintf("%x", sum.Sum(nil)) != checksum {
		return fmt.Errorf("%s: SHA256 mismatch", url)
	}
	return os.Rename(f.Name(), dst)
}
