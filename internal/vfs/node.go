package vfs

import (
	"crypto/sha256"
	"io"
	"os"
	"syscall"
	"time"
)

const pageSize = 4096

func (n *Node) Close() error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	delete(n.fs.opened, n)
	if n.file != nil {
		return n.file.Close()
	}
	return nil
}

func (n *Node) Sync() error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed || n.flags&oPath != 0 {
		return syscall.EBADF
	}
	if n.file != nil {
		return n.file.Sync()
	}
	return n.fs.sync()
}

// Immutable lends original archive bytes for read-only use or MAP_PRIVATE.
// File writes and MAP_SHARED always allocate distinct overlay pages.
func (n *Node) Immutable() []byte {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed || n.flags&oPath != 0 || n.flags&3 == 1 {
		return nil
	}
	return n.inode.immutable()
}

func (i *inode) immutable() []byte {
	if i.original && i.Mode&TypeMask == Regular && len(i.pages) == 0 && i.Size == int64(len(i.data)) {
		return i.data
	}
	return nil
}

func (n *Node) ReadAt(b []byte, off int64) (int, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if off < 0 {
		return 0, syscall.EINVAL
	}
	if n.closed || n.flags&oPath != 0 || n.flags&3 == 1 {
		return 0, syscall.EBADF
	}
	if n.inode.Mode&TypeMask == Directory {
		return 0, syscall.EISDIR
	}
	if len(b) == 0 {
		return 0, nil
	}
	if n.host != nil {
		if n.file != nil {
			return n.file.ReadAt(b, off)
		}
		file, err := n.host.root.Open(n.relative())
		if err != nil {
			return 0, err
		}
		defer file.Close()
		return file.ReadAt(b, off)
	}
	return n.inode.ReadAt(b, off)
}

// Caller holds the volume lock.
func (i *inode) ReadAt(b []byte, off int64) (int, error) {
	if off >= i.Size {
		return 0, io.EOF
	}
	count := int(min(int64(len(b)), i.Size-off))
	left := b[:count]
	for len(left) > 0 {
		base := off &^ (pageSize - 1)
		pos := off - base
		size := min(int64(len(left)), pageSize-pos)
		dst := left[:size]
		if p := i.pages[base]; p != nil {
			copy(dst, p[pos:])
		} else if off < int64(len(i.data)) {
			clear(dst[copy(dst, i.data[off:]):])
		} else {
			clear(dst)
		}
		left, off = left[size:], off+size
	}
	if count < len(b) {
		return count, io.EOF
	}
	return count, nil
}

func (n *Node) change() {
	n.inode.Ctime = time.Now().UnixNano()
	n.fs.dirty = true
}

func (n *Node) resize(size int64) {
	i := n.inode
	delete(n.fs.disk.current.byInode, i.Ino)
	if size < i.Size {
		i.data = i.data[:min(size, int64(len(i.data)))]
		for base, p := range i.pages {
			if base >= size {
				if _, mapped := n.fs.shared[i][base]; mapped {
					// Existing MAP_SHARED mappings and native translations
					// still point at this page, including across regrowth.
					clear(p)
				} else {
					delete(i.pages, base)
				}
			} else if size-base < pageSize {
				clear(p[size-base:])
			}
		}
	} else if size > i.Size {
		// Writes outside the file through a live mapping must not fill
		// the new hole when the file grows.
		for base := range n.fs.shared[i] {
			if base < size && i.Size-base < pageSize {
				clear(i.pages[base][max(0, i.Size-base):min(pageSize, size-base)])
			}
		}
	}
	i.Size = size
	n.change()
	i.Mtime = i.Ctime
}

// Archive pages are copied only on first write or shared mapping. Holes take
// no space even when a program preallocates a large file using ftruncate.
func (i *inode) page(base int64) []byte {
	if p := i.pages[base]; p != nil {
		return p
	}
	p := make([]byte, pageSize)
	if base < int64(len(i.data)) {
		copy(p, i.data[base:])
	}
	if i.pages == nil {
		i.pages = make(map[int64][]byte)
	}
	i.pages[base] = p
	return p
}

// SharedPage exposes an aligned file page to the guest address space. The
// scheduler must synchronize CPU access with concurrent host file operations.
func (n *Node) SharedPage(off int64) (*[pageSize]byte, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed || n.flags&oPath != 0 || n.flags&3 == 1 {
		return nil, syscall.EBADF
	}
	if n.host != nil || n.inode.Mode&TypeMask != Regular {
		return nil, syscall.ENODEV
	}
	if off < 0 || off%pageSize != 0 || off >= n.inode.Size {
		return nil, syscall.EINVAL
	}
	return n.fs.share(n.inode, off), nil
}

func (n *Node) writableFile() error {
	if n.closed || n.flags&oPath != 0 || n.flags&3 == 0 {
		return syscall.EBADF
	}
	if n.inode.Mode&TypeMask == Directory {
		return syscall.EISDIR
	}
	return n.writable()
}

func (n *Node) WriteAt(b []byte, off int64) (int, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writableFile(); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, syscall.EINVAL
	}
	if len(b) == 0 {
		return 0, nil
	}
	if n.host != nil {
		file := n.file
		if file == nil {
			var err error
			file, err = n.host.root.OpenFile(n.relative(), os.O_WRONLY, 0)
			if err != nil {
				return 0, err
			}
			defer file.Close()
		}
		if n.flags&oAppend != 0 {
			return file.Write(b)
		}
		return file.WriteAt(b, off)
	}
	if n.flags&oAppend != 0 {
		off = n.inode.Size
	}
	end := off + int64(len(b))
	if end < off {
		return 0, syscall.EFBIG
	}
	if !n.available(end) {
		return 0, syscall.ENOSPC
	}
	n.resize(max(n.inode.Size, end))
	count := len(b)
	for len(b) > 0 {
		base := off &^ (pageSize - 1)
		written := copy(n.inode.page(base)[off-base:], b)
		b, off = b[written:], off+int64(written)
	}
	return count, nil
}

func (n *Node) Truncate(size int64) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writableFile(); err != nil {
		return err
	}
	if size < 0 {
		return syscall.EINVAL
	}
	if n.host != nil {
		if n.file != nil {
			return n.file.Truncate(size)
		}
		file, err := n.host.root.OpenFile(n.relative(), os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		defer file.Close()
		return file.Truncate(size)
	}
	if !n.available(size) {
		return syscall.ENOSPC
	}
	n.resize(size)
	return nil
}

func (n *Node) Chmod(mode uint32) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writable(); err != nil {
		return err
	}
	if n.host != nil {
		if n.file != nil {
			return n.file.Chmod(os.FileMode(mode & 0777))
		}
		return n.host.root.Chmod(n.relative(), os.FileMode(mode&0777))
	}
	n.inode.Mode = n.inode.Mode&TypeMask | mode&07777
	n.change()
	return nil
}

func (n *Node) Chown(uid, gid int) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writable(); err != nil {
		return err
	}
	if n.host != nil {
		if n.file != nil {
			return n.file.Chown(uid, gid)
		}
		return n.host.root.Lchown(n.relative(), uid, gid)
	}
	if uid >= 0 {
		n.inode.UID = uint32(uid)
	}
	if gid >= 0 {
		n.inode.GID = uint32(gid)
	}
	n.change()
	return nil
}

func (n *Node) Chtimes(atime, mtime int64) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writable(); err != nil {
		return err
	}
	if n.host != nil {
		return n.host.root.Chtimes(n.relative(), time.Unix(0, atime), time.Unix(0, mtime))
	}
	n.inode.Atime = atime
	n.inode.Mtime = mtime
	n.change()
	return nil
}

type PageRef struct {
	Ino    uint64
	Offset int64
}

// SharedPages identifies filesystem-backed mappings for a process snapshot.
func (f *FS) SharedPages() map[*[pageSize]byte]PageRef {
	f.mu.Lock()
	defer f.mu.Unlock()
	pages := map[*[pageSize]byte]PageRef{}
	add := func(i *inode) {
		for off, p := range i.pages {
			pages[(*[pageSize]byte)(p)] = PageRef{i.Ino, off}
		}
	}
	for _, i := range f.files {
		add(i)
	}
	for i := range f.shared {
		add(i)
	}
	for n := range f.opened {
		if n.host == nil {
			add(n.inode)
		}
	}
	return pages
}
func (f *FS) RestorePage(ref PageRef) (*[pageSize]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.orphans[ref.Ino]
	if i == nil {
		for _, v := range f.files {
			if v.Ino == ref.Ino {
				i = v
				break
			}
		}
	}
	if i == nil || i.pages[ref.Offset] == nil {
		return nil, syscall.ESTALE
	}
	return f.share(i, ref.Offset), nil
}

func (f *FS) share(i *inode, off int64) *[pageSize]byte {
	p := i.page(off)
	if f.shared == nil {
		f.shared = make(map[*inode]map[int64][32]byte)
	}
	if f.shared[i] == nil {
		f.shared[i] = make(map[int64][32]byte)
	}
	if _, ok := f.shared[i][off]; !ok {
		f.shared[i][off] = sha256.Sum256(p)
	}
	return (*[pageSize]byte)(p)
}

// Writes through MAP_SHARED bypass Node.WriteAt. Detect changes at sync time
// without advancing the persistent generation for read-only mappings.
func (f *FS) checkShared() {
	for i, offsets := range f.shared {
		for off, previous := range offsets {
			data := i.pages[off]
			if data == nil {
				delete(offsets, off)
				continue
			}
			if sum := sha256.Sum256(data); sum != previous {
				offsets[off] = sum
				delete(f.disk.current.byInode, i.Ino)
				i.Ctime = time.Now().UnixNano()
				i.Mtime = i.Ctime
				f.dirty = true
			}
		}
	}
}

// Dup retains a guest inode for an independent open handle (e.g. SCM_RIGHTS).
func (n *Node) Dup() (*Node, error) {
	f := n.fs
	f.mu.Lock()
	defer f.mu.Unlock()
	if n.closed {
		return nil, syscall.EBADF
	}
	if n.host != nil {
		return nil, syscall.ENOTSUP
	}
	dup := *n
	f.opened[&dup] = true
	return &dup, nil
}

// PunchHole clears existing pages in place to preserve live MAP_SHARED views.
func (n *Node) PunchHole(start, length int64) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writableFile(); err != nil {
		return err
	}
	if start < 0 || length <= 0 || start+length < start {
		return syscall.EINVAL
	}
	if n.host != nil {
		return syscall.ENOTSUP
	}
	end := min(n.inode.Size, start+length)
	if end <= start {
		return nil
	}
	i := n.inode
	delete(n.fs.disk.current.byInode, i.Ino)
	for base := start &^ (pageSize - 1); base < min(end, int64(len(i.data))); base += pageSize {
		i.page(base)
	}
	for base, p := range i.pages {
		if base < end && base+pageSize > start {
			clear(p[max(0, start-base):min(pageSize, end-base)])
		}
	}
	n.change()
	i.Mtime = i.Ctime
	return nil
}
