package oci

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ClarkQAQ/podkit/internal/filelock"
)

func validateName(name string) error {
	if !filepath.IsLocal(name) || name == "." || filepath.Base(name) != name {
		return fmt.Errorf("expected a container name, got %q", name)
	}
	return nil
}

// Serialize local metadata changes across processes. Pulls and guest
// execution take place outside this lock.
func withStoreLock(dir string, fn func() error) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return withLockFile(dir, os.O_RDWR|os.O_CREATE, fn)
}

// Older stores may have no lock yet. A query must not create one.
func withStoreReadLock(dir string, fn func() error) error {
	return withLockFile(dir, os.O_RDONLY, fn)
}

func withLockFile(dir string, flags int, fn func() error) error {
	f, err := os.OpenFile(filepath.Join(dir, ".store.lock"), flags, 0600)
	if flags == os.O_RDONLY && errors.Is(err, os.ErrNotExist) {
		return fn()
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := filelock.Lock(f); err != nil {
		return err
	}
	return fn()
}
