package build

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/storage"
)

// One live lease per build lets separate CLI processes build concurrently.
// Hold the directory lock only to access leases and cache indexes.
func beginBuild(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	var lease *os.File
	err := filelock.WithStore(dir, os.O_RDWR|os.O_CREATE, func() error {
		if err := os.MkdirAll(filepath.Join(dir, "steps"), 0755); err != nil {
			return err
		}
		f, err := os.CreateTemp(dir, ".active-")
		if err != nil {
			return err
		}
		if ok, err := filelock.TryLease(f); !ok {
			f.Close()
			os.Remove(f.Name())
			return errors.Join(errors.New("cannot acquire build lease"), err)
		}
		lease = f
		return nil
	})
	if err != nil {
		return nil, err
	}
	return func() {
		lease.Close()
		os.Remove(lease.Name())
	}, nil
}

// Prune returns false when a live build is using the cache.
func Prune(home storage.Home) (bool, error) {
	home, err := home.Managed()
	if err != nil {
		return false, err
	}
	dir := home.Path("build")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	active := false
	err = filelock.WithStore(dir, os.O_RDWR|os.O_CREATE, func() error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".active-") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			ok, err := filelock.TryLease(f)
			f.Close()
			if err != nil {
				return err
			}
			if !ok {
				active = true
				return nil
			}
			os.Remove(path)
		}
		return errors.Join(os.RemoveAll(filepath.Join(dir, "steps")), os.RemoveAll(filepath.Join(dir, "mounts")))
	})
	return !active, err
}

func digest(parts ...any) string {
	sum := sha256.New()
	// All callers pass JSON-compatible metadata.
	_ = json.NewEncoder(sum).Encode(parts)
	return fmt.Sprintf("%x", sum.Sum(nil))
}

func (b *builder) readIndex(path string) ([]byte, error) {
	if b.NoCache {
		return nil, nil
	}
	var data []byte
	err := filelock.WithStore(b.cache, os.O_RDWR, func() error {
		var err error
		data, err = os.ReadFile(path)
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func (b *builder) writeIndex(path string, data []byte) error {
	return filelock.WithStore(b.cache, os.O_RDWR, func() error {
		return os.WriteFile(path, data, 0600)
	})
}

// A cache entry points to an immutable checkpoint. An execution can produce
// a different result with --no-cache, so give it a new identity. Other builds
// can still open the old checkpoint until the next prune.
func (b *builder) cached(s *stage, step, input string, execute func(*vfs.FS) error) error {
	key := digest("podkit-build-v2", b.Platform, s.parent, step, s.config, s.args, input)
	index := filepath.Join(b.cache, "steps", key)
	id, err := b.readIndex(index)
	if err != nil {
		return err
	}
	if len(id) == 16 {
		parent := fmt.Sprintf("%x", id)
		file := index + "-" + parent
		if _, err := os.Stat(file); err == nil {
			s.overlay, s.parent, s.fs = file, parent, nil
			fmt.Fprintln(b.Output, "  CACHED")
			return nil
		}
	}
	fs, err := s.files()
	if err != nil {
		return err
	}
	if err := execute(fs); err != nil {
		return err
	}
	if err := b.ctx.Err(); err != nil {
		return err
	}
	id = make([]byte, 16)
	rand.Read(id)
	parent := fmt.Sprintf("%x", id)
	file := index + "-" + parent
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = errors.Join(fs.WriteOverlay(f), f.Close(), b.ctx.Err())
	if err == nil {
		err = b.writeIndex(index, id)
	}
	if err != nil {
		os.Remove(file)
		return err
	}
	s.overlay, s.parent = file, parent
	return nil
}

// A cache hit can skip loading all intermediate filesystems. Materialize
// just the last checkpoint when a command needs to read or modify its tree.
func (s *stage) files() (*vfs.FS, error) {
	if s.fs != nil {
		return s.fs, nil
	}
	var fs *vfs.FS
	if s.base == nil {
		fs = vfs.New()
		// The empty scratch root has no source timestamp.
		root, _ := fs.Lookup("/", false)
		if err := root.Chtimes(0, 0); err != nil {
			return nil, err
		}
	} else {
		var err error
		fs, err = vfs.Load(s.base.RootFS())
		if err != nil {
			return nil, err
		}
	}
	if s.overlay != "" {
		f, err := os.Open(s.overlay)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if err := fs.ApplyOverlay(f); err != nil {
			return nil, err
		}
	}
	s.fs = fs
	return fs, nil
}
