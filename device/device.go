// Package device connects Linux character devices to host implementations.
package device

import (
	"context"
	"io"
	"path"
	"sync"
	"syscall"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// Memory addresses the guest process issuing an ioctl.
type Memory interface {
	Read(addr uint64, dst []byte) bool
	Write(addr uint64, src []byte) bool
}

type File interface {
	io.ReadWriteCloser
	Poll() uint16
	Ioctl(ctx context.Context, m Memory, request, arg uint64) (int64, error)
}

const (
	In  = 1
	Out = 4
	Hup = 16
)

type opener func(flags int) (File, error)

type Bus struct {
	mu    sync.RWMutex
	fs    *vfs.FS
	files map[string]opener
}

func New(fs *vfs.FS) *Bus { return &Bus{fs: fs, files: make(map[string]opener)} }

func (b *Bus) Register(name string, open func(int) (File, error)) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.files[name]; ok {
		return syscall.EEXIST
	}
	if err := b.fs.MkdirAll(path.Dir(name), 0755); err != nil {
		return err
	}
	if err := b.fs.Mknod(name, 0020666); err != nil {
		return err
	}
	b.files[name] = open
	return nil
}

func (b *Bus) Remove(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.files[name] == nil {
		return syscall.ENOENT
	}
	delete(b.files, name)
	return b.fs.Remove(name, false)
}

// Open returns nil for paths handled by the regular filesystem.
func (b *Bus) Open(name string, flags int) (File, error) {
	if b == nil || flags&0x200000 != 0 { // O_PATH
		return nil, nil
	}
	b.mu.RLock()
	open := b.files[name]
	b.mu.RUnlock()
	if open == nil {
		return nil, nil
	}
	return open(flags)
}
