package podkit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"sync"
	"syscall"
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// Files accesses absolute guest paths in the VM's default mount namespace.
// It is available from Open until VM.Close, even when no command is running.
type Files struct {
	access    sync.Locker // Also synchronizes guest CPUs using shared file mappings.
	fs        *vfs.FS
	readonly  bool
	checkMove func(string) error
}

func (d *Files) close() {
	d.access.Lock()
	d.fs = nil
	d.access.Unlock()
}

func (d *Files) do(ctx context.Context, op, name string, fn func(*vfs.FS) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.access.Lock()
	defer d.access.Unlock()
	if d.fs == nil {
		return fs.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fn(d.fs); err != nil {
		return &fs.PathError{Op: op, Path: name, Err: err}
	}
	return nil
}

func (d *Files) ReadFile(ctx context.Context, name string) ([]byte, error) {
	var data []byte
	err := d.do(ctx, "read", name, func(f *vfs.FS) error {
		var err error
		data, err = f.ReadFile(name)
		return err
	})
	return data, err
}

// WriteFile creates or replaces a file. If the replacement would exceed
// the PodKit quota, the original file is left intact.
func (d *Files) WriteFile(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	return d.mutate(ctx, "write", name, func(f *vfs.FS) error {
		return f.WriteFile(name, data, guestPerm(perm))
	})
}

func (d *Files) Open(ctx context.Context, name string) (*File, error) {
	return d.OpenFile(ctx, name, os.O_RDONLY, 0)
}

// OpenFile accepts os.O_* flags. O_TRUNC takes effect at open time.
// Use WriteFile to check the quota before replacing a whole file.
func (d *Files) OpenFile(ctx context.Context, name string, flag int, perm fs.FileMode) (*File, error) {
	var file *File
	run := d.do
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_APPEND|os.O_TRUNC) != 0 {
		run = d.mutate
	}
	err := run(ctx, "open", name, func(f *vfs.FS) error {
		n, err := f.OpenFile(name, flag, guestPerm(perm))
		if err != nil {
			return err
		}
		file = &File{files: d, node: n, name: name, syncWrites: flag&os.O_SYNC != 0, appendMode: flag&os.O_APPEND != 0}
		return nil
	})
	return file, err
}

func (d *Files) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	var info fs.FileInfo
	err := d.do(ctx, "stat", name, func(f *vfs.FS) error {
		n, err := f.Lookup(name, true)
		if err != nil {
			return err
		}
		info = fileInfo{path.Base(name), n.Stat()}
		return nil
	})
	return info, err
}

// ReadDir returns the directory entries sorted by name.
func (d *Files) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	err := d.do(ctx, "readdir", name, func(f *vfs.FS) error {
		n, err := f.Lookup(name, true)
		if err != nil {
			return err
		}
		list, err := n.ReadDir()
		if err != nil {
			return err
		}
		entries = make([]fs.DirEntry, len(list))
		for i, e := range list {
			entries[i] = fs.FileInfoToDirEntry(fileInfo{e.Name, e.Info})
		}
		return nil
	})
	return entries, err
}

func (d *Files) Mkdir(ctx context.Context, name string, perm fs.FileMode) error {
	return d.mutate(ctx, "mkdir", name, func(f *vfs.FS) error {
		return f.Mkdir(name, guestPerm(perm))
	})
}

func (d *Files) MkdirAll(ctx context.Context, name string, perm fs.FileMode) error {
	return d.mutate(ctx, "mkdir", name, func(f *vfs.FS) error {
		return f.MkdirAll(name, guestPerm(perm))
	})
}

// Remove deletes a file, symbolic link or empty directory.
func (d *Files) Remove(ctx context.Context, name string) error {
	return d.mutate(ctx, "remove", name, func(f *vfs.FS) error {
		err := f.Remove(name, false)
		if errors.Is(err, syscall.EISDIR) {
			return f.Remove(name, true)
		}
		return err
	})
}

func (d *Files) Rename(ctx context.Context, old, name string) error {
	return d.mutate(ctx, "rename", old, func(f *vfs.FS) error {
		return f.Rename(old, name)
	})
}

func (d *Files) Chmod(ctx context.Context, name string, mode fs.FileMode) error {
	return d.mutate(ctx, "chmod", name, func(f *vfs.FS) error {
		n, err := f.Lookup(name, true)
		if err != nil {
			return err
		}
		return n.Chmod(guestPerm(mode))
	})
}

// File is a streaming guest file. Each open has its own offset.
type File struct {
	files      *Files
	node       *vfs.Node
	name       string
	offset     int64
	syncWrites bool
	appendMode bool
}

func (f *File) Read(p []byte) (int, error) {
	f.files.access.Lock()
	defer f.files.access.Unlock()
	if f.files.fs == nil || f.node == nil {
		return 0, fs.ErrClosed
	}
	n, err := f.node.ReadAt(p, f.offset)
	f.offset += int64(n)
	return n, err
}

func (f *File) Write(p []byte) (int, error) {
	f.files.access.Lock()
	defer f.files.access.Unlock()
	if f.files.fs == nil || f.node == nil {
		return 0, fs.ErrClosed
	}
	if f.files.readonly {
		return 0, syscall.EROFS
	}
	n, err := f.node.WriteAs(p, &f.offset, false)
	if f.syncWrites && n > 0 {
		err = errors.Join(err, f.node.Sync())
	}
	return n, err
}

func (f *File) Stat() (fs.FileInfo, error) {
	f.files.access.Lock()
	defer f.files.access.Unlock()
	if f.files.fs == nil || f.node == nil {
		return nil, fs.ErrClosed
	}
	return fileInfo{path.Base(f.name), f.node.Stat()}, nil
}

func (f *File) Close() error {
	f.files.access.Lock()
	defer f.files.access.Unlock()
	if f.files.fs == nil || f.node == nil {
		return fs.ErrClosed
	}
	err := f.node.Close()
	f.node = nil
	return err
}

type fileInfo struct {
	name string
	info vfs.Info
}

func (i fileInfo) Name() string       { return i.name }
func (i fileInfo) Size() int64        { return i.info.Size }
func (i fileInfo) IsDir() bool        { return i.info.Mode&vfs.TypeMask == vfs.Directory }
func (i fileInfo) ModTime() time.Time { return time.Unix(0, i.info.Mtime) }
func (i fileInfo) Sys() any           { return i.info }

var specialPerms = [...]struct {
	goMode fs.FileMode
	guest  uint32
}{
	{fs.ModeSetuid, 04000},
	{fs.ModeSetgid, 02000},
	{fs.ModeSticky, 01000},
}

func guestPerm(mode fs.FileMode) uint32 {
	perm := uint32(mode.Perm())
	for _, bit := range specialPerms {
		if mode&bit.goMode != 0 {
			perm |= bit.guest
		}
	}
	return perm
}

func (i fileInfo) Mode() fs.FileMode {
	mode := fs.FileMode(i.info.Mode & 0777)
	for _, bit := range specialPerms {
		if i.info.Mode&bit.guest != 0 {
			mode |= bit.goMode
		}
	}
	switch i.info.Mode & vfs.TypeMask {
	case vfs.Directory:
		mode |= fs.ModeDir
	case vfs.Symlink:
		mode |= fs.ModeSymlink
	case vfs.FIFO:
		mode |= fs.ModeNamedPipe
	case 0020000:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case 0060000:
		mode |= fs.ModeDevice
	case 0140000:
		mode |= fs.ModeSocket
	}
	return mode
}
