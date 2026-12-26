// Package shm shares /dev/shm files directly between the guest and Go.
package shm

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type Info struct {
	ID         uint32
	Size       int64
	Pages      uint32
	Generation uint32
	Writable   bool
	Guest      bool
}

type Export struct {
	Info  Info
	Name  string
	Ino   uint64
	Mtime int64
}

type State struct {
	Exports []Export
	Next    uint32
}

type handle struct {
	Export
	node *vfs.Node
}

type Device struct {
	access  sync.Locker
	mu      sync.Mutex
	fs      *vfs.FS
	next    uint32
	handles map[uint32]*handle
}

type File struct {
	d  *Device
	ID uint32
}

func New(f *vfs.FS) *Device { return NewSynchronized(f, &sync.Mutex{}) }
func NewSynchronized(f *vfs.FS, access sync.Locker) *Device {
	return &Device{access: access, fs: f, next: 1, handles: make(map[uint32]*handle)}
}

func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	for _, h := range d.handles {
		err = errors.Join(err, h.node.Close())
	}
	d.handles = nil
	return err
}

func (d *Device) OpenID(id uint32) (*File, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handles[id] == nil {
		return nil, fs.ErrNotExist
	}
	return &File{d, id}, nil
}

func (d *Device) Open(ctx context.Context, name string) (*File, error) {
	return d.open(ctx, name, 0, 0, false)
}

func (d *Device) Create(ctx context.Context, name string, size int64, mode fs.FileMode) (*File, error) {
	return d.open(ctx, name, size, mode, true)
}

func (d *Device) open(ctx context.Context, name string, size int64, mode fs.FileMode, create bool) (*File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name = strings.TrimPrefix(strings.TrimPrefix(name, "/dev/shm/"), "/")
	if !fs.ValidPath(name) || name == "." || name != path.Base(name) || strings.ContainsRune(name, 0) || size < 0 {
		return nil, fs.ErrInvalid
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handles == nil {
		return nil, fs.ErrClosed
	}
	if err := d.fs.MkdirAll("/dev/shm", 01777); err != nil {
		return nil, err
	}
	flags := 2
	if create {
		flags |= 0xc0
	} // O_CREAT | O_EXCL
	node, err := d.fs.Open("/dev/shm/"+name, flags, uint32(mode.Perm()))
	if err != nil {
		return nil, err
	}
	if create {
		if err := node.Truncate(size); err != nil {
			node.Close()
			d.fs.Remove("/dev/shm/"+name, false)
			return nil, err
		}
	}
	for d.next == 0 || d.handles[d.next] != nil {
		d.next++
	}
	id := d.next
	d.next++
	h := &handle{node: node}
	h.Info = Info{ID: id, Guest: !create, Writable: true}
	h.update(node.Stat())
	d.handles[id] = h
	return &File{d, id}, nil
}

func (h *handle) update(st vfs.Info) {
	h.Name, h.Ino, h.Mtime = h.node.Path(), st.Ino, st.Mtime
	h.Info.Size = st.Size
	h.Info.Pages = uint32((uint64(st.Size) + 4095) / 4096)
	h.Info.Generation++
}

func (f *File) Info() (Info, error) {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	h := f.d.handles[f.ID]
	if h == nil {
		return Info{}, fs.ErrClosed
	}
	return h.Info, nil
}

func (f *File) Stale(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	h := f.d.handles[f.ID]
	if h == nil {
		return false, fs.ErrClosed
	}
	st := h.node.Stat()
	return st.Size != h.Info.Size || st.Mtime != h.Mtime, nil
}

func (f *File) Refresh(ctx context.Context, force bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	h := f.d.handles[f.ID]
	if h == nil {
		return fs.ErrClosed
	}
	st := h.node.Stat()
	if force || st.Size != h.Info.Size || st.Mtime != h.Mtime {
		h.update(st)
	}
	return nil
}

func (f *File) Release(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	h := f.d.handles[f.ID]
	if h == nil {
		return fs.ErrClosed
	}
	delete(f.d.handles, f.ID)
	return h.node.Close()
}

func (f *File) ReadAt(b []byte, off int64) (int, error) {
	f.d.access.Lock()
	defer f.d.access.Unlock()
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	h := f.d.handles[f.ID]
	if h == nil {
		return 0, fs.ErrClosed
	}
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if len(b) > 0 && off >= h.Info.Size {
		return 0, io.EOF
	}
	n, err := h.node.ReadAt(b[:min(int64(len(b)), max(0, h.Info.Size-off))], off)
	if n < len(b) && err == nil {
		err = io.EOF
	}
	return n, err
}
func (f *File) WriteAt(b []byte, off int64) (int, error) {
	f.d.access.Lock()
	defer f.d.access.Unlock()
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	h := f.d.handles[f.ID]
	if h == nil {
		return 0, fs.ErrClosed
	}
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if !h.Info.Writable {
		return 0, fs.ErrPermission
	}
	if int64(len(b)) > min(h.Info.Size, h.node.Stat().Size)-off {
		return 0, io.ErrShortWrite
	}
	n, err := h.node.WriteAt(b, off)
	if err == nil {
		h.Mtime = h.node.Stat().Mtime
	}
	return n, err
}

func (d *Device) Snapshot() (State, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handles == nil {
		return State{}, fs.ErrClosed
	}
	s := State{Next: d.next}
	for _, h := range d.handles {
		h.Name = h.node.Path()
		s.Exports = append(s.Exports, h.Export)
	}
	return s, nil
}

func (d *Device) Restore(s State) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handles == nil {
		return fs.ErrClosed
	}
	if len(d.handles) != 0 {
		return fs.ErrExist
	}
	handles := make(map[uint32]*handle)
	defer func() {
		for _, h := range handles {
			h.node.Close()
		}
	}()
	for _, ex := range s.Exports {
		if ex.Info.ID == 0 || handles[ex.Info.ID] != nil || ex.Info.Size < 0 {
			return fs.ErrInvalid
		}
		n, err := d.fs.Reopen(ex.Name, ex.Ino, 2)
		if err != nil {
			return err
		}
		handles[ex.Info.ID] = &handle{ex, n}
	}
	d.handles, d.next = handles, s.Next
	handles = nil
	return nil
}
