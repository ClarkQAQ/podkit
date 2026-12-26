package vfs

import (
	"errors"
	"io"
	"maps"
	"slices"
)

// WriteOverlay checkpoints an unmounted build stage relative to its original
// archive. The checkpoint has no writable disk, locks or machine state.
func (f *FS) WriteOverlay(w io.Writer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disk.path != "" || f.disk.dir != "" {
		return errors.New("cannot checkpoint a persistent disk as a build stage")
	}
	return f.encode(w, identity{Base: f.disk.Base}, false)
}

// ApplyOverlay restores a checkpoint on a freshly loaded copy of its base.
func (f *FS) ApplyOverlay(r io.Reader) error {
	img, err := decode(r)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disk.path != "" || img.Disk != (identity{Base: f.disk.Base}) {
		return errors.New("build checkpoint base mismatch")
	}
	return f.apply(img, false)
}

// TemporarySetup tracks nodes created while bootstrapping a build command.
// Keep replacements and directories populated by the command itself.
func (f *FS) TemporarySetup(setup func() error) (func(), error) {
	f.mu.Lock()
	before := f.next
	f.mu.Unlock()
	if err := setup(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	added := map[string]*inode{}
	for name, n := range f.files {
		if n.Ino > before {
			added[name] = n
		}
	}
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		names := slices.Sorted(maps.Keys(added))
		for _, name := range slices.Backward(names) {
			n := f.files[name]
			if n == added[name] && (n.Mode&TypeMask != Directory || f.empty(name)) {
				f.unlink(&Node{fs: f, name: name, inode: n})
			}
		}
	}, nil
}
