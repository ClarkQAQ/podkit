package filelock

import (
	"errors"
	"os"
	"path/filepath"
)

// WithStore serializes access to image and container metadata. A read of an
// empty or legacy store must not create a lock file.
func WithStore(dir string, flags int, fn func() error) error {
	f, err := os.OpenFile(filepath.Join(dir, ".store.lock"), flags, 0600)
	if flags == os.O_RDONLY && errors.Is(err, os.ErrNotExist) {
		return fn()
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := Lock(f); err != nil {
		return err
	}
	return fn()
}
