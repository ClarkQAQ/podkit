package vfs

import (
	"crypto/sha256"
	"io"
	"math"
	"os"
	"syscall"
	"time"
)

const pageSize = 4096

// Reopen creates another handle for a regular file. Guest inodes remain
// accessible after unlink. Host mounts must still resolve to the same file.
func (n *Node) Reopen(flags int) (*Node, error) {
	f := n.fs
	f.mu.Lock()
	defer f.mu.Unlock()
	if n.closed {
		return nil, syscall.EBADF
	}
	if flags&oPath != 0 {
		flags &= oPath | oDirectory | oNoFollow
	}
	if flags&oDirectory != 0 {
		return nil, syscall.ENOTDIR
	}
	if flags&(oCreate|oExcl) == oCreate|oExcl {
		return nil, syscall.EEXIST
	}
	if flags&(3|oTrunc) != 0 {
		if err := n.writable(); err != nil {
			return nil, err
		}
	}
	r := *n
	flags &^= oCreate | oExcl
	r.flags = flags &^ oTrunc
	if n.host != nil {
		r.file, r.hostDir = nil, nil
		// Verify the identity before truncating a possibly replaced host path.
		if flags&oTrunc != 0 && flags&3 == 0 {
			r.flags |= 2
		}
		if err := r.openHost(0); err != nil {
			return nil, err
		}
		if r.inode.Ino != n.inode.Ino {
			r.closeHost()
			return nil, syscall.ESTALE
		}
		if flags&oTrunc != 0 {
			if err := r.truncateHost(r.file, 0); err != nil {
				r.closeHost()
				return nil, err
			}
			r.flags = flags &^ oTrunc
		}
	} else if flags&oTrunc != 0 {
		r.truncate(0)
	}
	f.opened[&r] = true
	return &r, nil
}

func (n *Node) Close() error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	tracked := n.fs.opened[n]
	delete(n.fs.opened, n)
	if tracked && n.inode.Nlink == 0 {
		n.releaseInode()
	}
	if tracked && n.guest != nil && n.guest.tempBase() != "" {
		if n.fs.views[n.fs.namespace] == nil || n.fs.detached[n.guest] != nil {
			n.fs.discardTempRoots()
		}
	}
	return n.closeHost()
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
	if n.hostDir != nil {
		f, err := n.hostDir.root.Open(".")
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Sync()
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
	if i.original && i.extents == nil && i.Mode&TypeMask == Regular && len(i.pages) == 0 && len(i.holes) == 0 && i.Size == int64(len(i.data)) {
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
		p := i.pages[base]
		if p == nil && i.extents != nil {
			var err error
			p, err = i.extents.page(base)
			if err != nil {
				return count - len(left), err
			}
		}
		if p != nil {
			copy(dst, p[pos:])
		} else if off < int64(len(i.data)) && !i.holes[base] {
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
		for base := range i.holes {
			if base >= size {
				delete(i.holes, base)
			}
		}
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
	if i.holes[base] {
		delete(i.holes, base)
	} else if base < int64(len(i.data)) {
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
	return n.SharedPageAs(off, false)
}

func (n *Node) SharedPageAs(off int64, exempt bool) (*[pageSize]byte, error) {
	var pages [1]*[pageSize]byte
	_, err := n.MapShared(off, pages[:], true, exempt)
	return pages[0], err
}

// MapShared admits all pages before allocating the first one. mmap may
// extend past EOF; remap_file_pages requires every page to exist.
func (n *Node) MapShared(off int64, pages []*[pageSize]byte, exact, exempt bool) (int, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed || n.flags&oPath != 0 || n.flags&3 == 1 {
		return 0, syscall.EBADF
	}
	if n.host != nil || n.inode.Mode&TypeMask != Regular {
		return 0, syscall.ENODEV
	}
	if off < 0 || off%pageSize != 0 {
		return 0, syscall.EINVAL
	}
	count := min(int64(len(pages)), rootPages(max(0, n.inode.Size-off)))
	if exact && count != int64(len(pages)) {
		return 0, syscall.EINVAL
	}
	if count == 0 {
		return 0, nil
	}
	if err := n.inode.prepareRange(off, off+(count-1)*pageSize+1); err != nil {
		return 0, err
	}
	if !n.admitPages(off, off+(count-1)*pageSize+1) {
		return 0, ErrMemoryLimit
	}
	if _, err := n.reserve(off, off+(count-1)*pageSize+1, false, exempt); err != nil {
		return 0, err
	}
	for j := range count {
		pages[j] = n.fs.share(n.inode, off+j*pageSize)
	}
	return int(count), nil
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
	return n.WriteAtAs(b, off, false)
}

func (n *Node) WriteAtAs(b []byte, off int64, exempt bool) (int, error) {
	return n.WriteAs(b, &off, exempt)
}

func (n *Node) SetAppend(on bool) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.closed {
		return syscall.EBADF
	}
	if n.file != nil {
		if err := setHostAppend(n.file, on); err != nil {
			return err
		}
	}
	n.flags &^= oAppend
	if on {
		n.flags |= oAppend
	}
	return nil
}

// WriteAs updates the caller's position under the same lock as the append.
func (n *Node) WriteAs(b []byte, pos *int64, exempt bool) (int, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writableFile(); err != nil {
		return 0, err
	}
	off := *pos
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
			flags := os.O_WRONLY
			if n.flags&oAppend != 0 {
				flags |= os.O_APPEND
			}
			file, err = n.host.root.OpenFile(n.relative(), flags, 0)
			if err != nil {
				return 0, err
			}
			defer file.Close()
		}
		return n.writeHost(file, b, pos)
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
	if err := n.inode.prepareRange(off, end); err != nil {
		return 0, err
	}
	if !n.admitPages(off, end) {
		return 0, ErrMemoryLimit
	}
	end, err := n.reserveGrowth(off, end, true, exempt)
	if end == off {
		return 0, err
	}
	b = b[:end-off]
	n.resize(max(n.inode.Size, end))
	n.writePages(b, off)
	*pos = end
	return len(b), err
}

func (n *Node) writePages(b []byte, off int64) {
	for len(b) > 0 {
		base := off &^ (pageSize - 1)
		written := copy(n.inode.page(base)[off-base:], b)
		b, off = b[written:], off+int64(written)
	}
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
			return n.truncateHost(n.file, size)
		}
		file, err := n.host.root.OpenFile(n.relative(), os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		defer file.Close()
		return n.truncateHost(file, size)
	}
	if !n.available(size) {
		return syscall.ENOSPC
	}
	if size != 0 && size != n.inode.Size {
		if err := n.inode.materialize(); err != nil {
			return err
		}
	}
	if _, err := n.reserveGrowth(size, size, false, false); err != nil {
		return err
	}
	n.truncate(size)
	return nil
}

func (n *Node) truncate(size int64) {
	if size == 0 {
		n.inode.extents = nil
	}
	// ftruncate and O_TRUNC release KEEP_SIZE reservations past the
	// requested EOF even when the visible length was already identical.
	if size <= n.inode.Size {
		n.freePages(int64((uint64(size)+pageSize-1)/pageSize), math.MaxInt64)
	}
	n.resize(size)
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
		root, name := n.hostPath()
		return root.Chmod(name, os.FileMode(mode&0777))
	}
	n.inode.Mode = n.inode.Mode&TypeMask | mode&07777
	n.change()
	return nil
}

func (n *Node) Chown(uid, gid int) error {
	return n.ChownAs(uid, gid, false)
}

func (n *Node) ChownAs(uid, gid int, exempt bool) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writable(); err != nil {
		return err
	}
	if n.host != nil {
		if n.host.owners != "" {
			current := n.inode.Info
			if uid >= 0 {
				current.UID = uint32(uid)
			}
			if gid >= 0 {
				current.GID = uint32(gid)
			}
			if err := n.host.setOwner(current.Ino, current.UID, current.GID); err != nil {
				return err
			}
			n.inode.Info = current
			return nil
		}
		if n.file != nil {
			return n.file.Chown(uid, gid)
		}
		root, name := n.hostPath()
		return root.Lchown(name, uid, gid)
	}
	user, group := n.inode.UID, n.inode.GID
	if uid >= 0 {
		user = uint32(uid)
	}
	if gid >= 0 {
		group = uint32(gid)
	}
	if err := n.chargeInode(user, group, true, exempt); err != nil {
		return err
	}
	n.inode.UID, n.inode.GID = user, group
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
		root, name := n.hostPath()
		return root.Chtimes(name, time.Unix(0, atime), time.Unix(0, mtime))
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
	if f.rootQuota != nil && i.pages[off] == nil {
		delete(f.disk.current.byInode, i.Ino)
		f.dirty = true
	}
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
	for i := range f.shared {
		f.checkSharedFile(i)
	}
}

func (f *FS) checkSharedFile(i *inode) {
	for off := range f.shared[i] {
		f.checkSharedPage(i, off)
	}
}

func (f *FS) checkSharedPage(i *inode, off int64) {
	offsets := f.shared[i]
	data := i.pages[off]
	if data == nil {
		delete(offsets, off)
		return
	}
	if sum := sha256.Sum256(data); sum != offsets[off] {
		offsets[off] = sum
		delete(f.disk.current.byInode, i.Ino)
		i.Ctime = time.Now().UnixNano()
		i.Mtime = i.Ctime
		f.dirty = true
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
	if err := n.inode.materialize(); err != nil {
		return err
	}
	first, last := rootPages(start), (start+length)/pageSize
	end := min(n.inode.Size, start+length)
	i := n.inode
	if q := n.fs.rootQuota; q != nil && n.isRootFile() {
		if err := n.punchRoot(start, end, first, last); err != nil {
			return err
		}
	} else {
		n.freePages(first, last)
	}
	if end <= start {
		return nil
	}
	delete(n.fs.disk.current.byInode, i.Ino)
	for base := start &^ (pageSize - 1); base < min(end, int64(len(i.data))); base += pageSize {
		if !i.holes[base] {
			i.page(base)
		}
	}
	for base, p := range i.pages {
		if base < end && base+pageSize > start {
			if _, shared := n.fs.shared[i][base]; !shared && n.pageQuota() != nil && base/pageSize >= first && base/pageSize < last {
				delete(i.pages, base)
				continue
			}
			clear(p[max(0, start-base):min(pageSize, end-base)])
		}
	}
	n.change()
	i.Mtime = i.Ctime
	return nil
}
