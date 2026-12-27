package oci

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClarkQAQ/podkit/internal/filelock"
	v1 "github.com/google/go-containerregistry/pkg/v1"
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
	return filelock.WithStore(dir, os.O_RDWR|os.O_CREATE, fn)
}

// Older stores may have no lock yet. A query must not create one.
func withStoreReadLock(dir string, fn func() error) error {
	return filelock.WithStore(dir, os.O_RDONLY, fn)
}

// Odd values identify a progress callback currently running under a lease.
var pullCallbacks sync.Map // *os.File -> *atomic.Uint64

// A callback can itself wait for a pull of this digest. If the same
// callback spans a full retry interval, yield the download lease. Both
// stages are private and commitImage still serializes their publication.
func waitImageLease(ctx context.Context, f *os.File) error {
	var owner *os.File
	var calls *atomic.Uint64
	var seq uint64
	pullCallbacks.Range(func(k, v any) bool {
		n := v.(*atomic.Uint64)
		if current := n.Load(); current%2 != 0 {
			lease := k.(*os.File)
			a, err := lease.Stat()
			b, err2 := f.Stat()
			if err == nil && err2 == nil && os.SameFile(a, b) {
				owner, calls, seq = lease, n, current
				return false
			}
		}
		return true
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(20 * time.Millisecond):
		if owner != nil && calls.Load() == seq {
			owner.Close()
		}
		return nil
	}
}

// A nil lease means the image is ready. Keep the lock file in place so
// concurrent processes always lock the same inode, even after a failed pull.
func imageLease(ctx context.Context, dir string, digest v1.Hash) (*os.File, error) {
	id := digest.String()
	if _, err := cachedImage(dir, id); !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	locks := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locks, 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(locks, digest.Hex), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	for {
		ok, err := filelock.TryLease(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		// Recheck after locking. Waiters can also proceed together as
		// soon as publication is visible, without lining up for the lease.
		if _, err := cachedImage(dir, id); !errors.Is(err, os.ErrNotExist) {
			f.Close()
			return nil, err
		}
		if ok {
			return f, nil
		}
		if err := waitImageLease(ctx, f); err != nil {
			f.Close()
			return nil, err
		}
	}
}
