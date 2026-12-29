package podkit

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"path"
	"strings"
	"sync"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// FileStat is the Linux inode metadata returned by FileInfo.Sys.
type FileStat = vfs.Info

func (d *Files) mutate(ctx context.Context, op, name string, fn func(*vfs.FS) error) error {
	if d.readonly {
		return &fs.PathError{Op: op, Path: name, Err: syscall.EROFS}
	}
	return d.do(ctx, op, name, fn)
}

// Exclusive stops guest CPUs and other Files operations during fn. Use only
// the supplied Files in fn. Close its handles before returning. The callback
// cannot exclude writers in a different VM or on the host.
func (d *Files) Exclusive(ctx context.Context, fn func(*Files) error) error {
	return d.do(ctx, "exclusive", "/", func(f *vfs.FS) error {
		view := &Files{access: new(sync.Mutex), fs: f, readonly: d.readonly, checkMove: d.checkMove}
		defer view.close()
		return fn(view)
	})
}

// Lstat returns metadata for the final entry without following a symlink.
func (d *Files) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	var info fs.FileInfo
	err := d.do(ctx, "lstat", name, func(f *vfs.FS) error {
		n, err := f.Lookup(name, false)
		if err == nil {
			info = fileInfo{path.Base(name), n.Stat()}
		}
		return err
	})
	return info, err
}

func (d *Files) Readlink(ctx context.Context, name string) (string, error) {
	var target string
	err := d.do(ctx, "readlink", name, func(f *vfs.FS) error {
		var err error
		target, err = f.Readlink(name)
		return err
	})
	return target, err
}

func (d *Files) Symlink(ctx context.Context, target, name string) error {
	return d.mutate(ctx, "symlink", name, func(f *vfs.FS) error {
		return f.Symlink(target, name)
	})
}

func (d *Files) Chown(ctx context.Context, name string, uid, gid int) error {
	return d.mutate(ctx, "chown", name, func(f *vfs.FS) error {
		n, err := f.Lookup(name, true)
		if err != nil {
			return err
		}
		return n.Chown(uid, gid)
	})
}

func (f *File) ReadAt(p []byte, off int64) (int, error) {
	f.files.access.Lock()
	defer f.files.access.Unlock()
	if f.files.fs == nil || f.node == nil {
		return 0, fs.ErrClosed
	}
	return f.node.ReadAt(p, off)
}

// CheckMoveSource reports EBUSY if a file in the tree has an open writer
// or a writable shared mapping. Run this in Exclusive immediately before
// comparing and removing the source to keep those checks atomic.
func (d *Files) CheckMoveSource(ctx context.Context, name string) error {
	return d.mutate(ctx, "checkmove", name, func(*vfs.FS) error { return d.checkMove(name) })
}

// RemoveAll removes a subtree without crossing a mount or following links.
func (d *Files) RemoveAll(ctx context.Context, name string) error {
	return d.mutate(ctx, "removeall", name, func(f *vfs.FS) error {
		return f.RemoveAll(name)
	})
}

// Replace publishes a staged file or directory on the same mount. The
// existing entry, including any children, is replaced only with overwrite.
// Guest operations cannot observe intermediate names. A failed rollback
// leaves the previous entry at the path reported by the error.
func (d *Files) Replace(ctx context.Context, old, name string, overwrite bool) error {
	return d.mutate(ctx, "replace", name, func(f *vfs.FS) error {
		err := f.RenameAt2(old, name, vfs.RenameNoReplace)
		if !overwrite || !errors.Is(err, fs.ErrExist) {
			return err
		}
		src, err := f.Lookup(old, false)
		if err != nil {
			return err
		}
		dst, err := f.Lookup(name, false)
		if err != nil {
			return err
		}
		a, b := src.Path(), dst.Path()
		if a == b || src.Stat().Ino == dst.Stat().Ino {
			return nil
		}
		if strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") {
			return syscall.EINVAL
		}
		if err := f.RenameAt2(old, name, vfs.RenameExchange); err == nil {
			return f.RemoveAll(old)
		} else if !errors.Is(err, syscall.EOPNOTSUPP) {
			return err
		}
		backup := path.Join(path.Dir(b), ".podkit-replace-"+rand.Text())
		if err := f.RenameAt2(name, backup, vfs.RenameNoReplace); err != nil {
			return err
		}
		if err := f.RenameAt2(old, name, vfs.RenameNoReplace); err != nil {
			if rollback := f.RenameAt2(backup, name, vfs.RenameNoReplace); rollback != nil {
				return errors.Join(err, &fs.PathError{Op: "restore", Path: backup, Err: rollback})
			}
			return err
		}
		return f.RemoveAll(backup)
	})
}

// Link makes a hard link without following the last component.
func (d *Files) Link(ctx context.Context, old, name string) error {
	return d.mutate(ctx, "link", name, func(f *vfs.FS) error { return f.Link(old, name) })
}

// WriteAt writes at a byte offset without advancing the stream.
func (f *File) WriteAt(p []byte, off int64) (int, error) {
	f.files.access.Lock()
	defer f.files.access.Unlock()
	if f.files.fs == nil || f.node == nil {
		return 0, fs.ErrClosed
	}
	if f.files.readonly {
		return 0, syscall.EROFS
	}
	if f.appendMode {
		return 0, syscall.EINVAL
	}
	n, err := f.node.WriteAt(p, off)
	if f.syncWrites && n > 0 {
		err = errors.Join(err, f.node.Sync())
	}
	return n, err
}
