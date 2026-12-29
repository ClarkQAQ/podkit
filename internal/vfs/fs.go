// Package vfs implements the Linux guest's file namespace.
package vfs

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Linux AArch64 values are independent of the host ABI.
const (
	Regular   = 0100000
	FIFO      = 0010000
	Directory = 0040000
	Symlink   = 0120000
	TypeMask  = 0170000

	oCreate    = 0x40
	oExcl      = 0x80
	oTrunc     = 0x200
	oAppend    = 0x400
	oDirectory = 0x4000
	oNoFollow  = 0x8000
	oPath      = 0x200000
	oTmpfile   = 0x400000
)

// Timestamps use nanoseconds since the Unix epoch.
type Info struct {
	Whiteout                  bool
	Ino                       uint64
	Mode, UID, GID, Nlink     uint32
	Size, Atime, Mtime, Ctime int64
}

type Entry struct {
	Name string
	Info
}

type directory struct {
	children map[string]*inode
	names    []string
}

type inode struct {
	attrs FileAttrs
	Info
	dir        *directory
	quota      *quotaState
	xattrs     map[string][]byte
	data       []byte // unmodified archive bytes or a symlink's target
	pages      map[int64][]byte
	extents    *readExtents
	holes      map[int64]bool // punched pages masking immutable archive data
	original   bool
	rootOrphan bool // unlinked writable-layer file retained by a descriptor or mapping
	linkable   bool // O_TMPFILE without O_EXCL, until the first successful link
}

type FS struct {
	*volume
	namespace uint64
	guests    []*GuestMount
	detached  detachedMounts
}

// An unlinked inode has no directory entry to identify its detached mount.
type detachedMounts map[*GuestMount]map[uint64]string

type volume struct {
	admitMemory func(int64) bool
	rootQuota   *quotaState
	quotaClock  func() int64
	views       map[uint64]*FS
	mountID     uint64
	mu          sync.Mutex
	files       map[string]*inode
	mounts      map[string]*mount
	opened      map[*Node]bool
	orphans     map[uint64]*inode
	shared      map[*inode]map[int64][32]byte
	next        uint64
	dirty       bool
	disk        store
}

type Node struct {
	guest   *GuestMount
	alias   string
	fs      *FS
	name    string
	inode   *inode
	host    *mount
	file    *os.File
	hostDir *hostDirectory
	flags   int
	closed  bool
}

func New() *FS {
	f := &FS{volume: &volume{files: make(map[string]*inode), mounts: make(map[string]*mount), opened: make(map[*Node]bool)}}
	f.views = map[uint64]*FS{0: f}
	f.insert("/", Directory|0755, nil)
	return f
}

func (f *FS) newInode(mode uint32, b []byte) *inode {
	now := time.Now().UnixNano()
	f.next++
	return &inode{Info: Info{Ino: f.next, Mode: mode, Size: int64(len(b)), Mtime: now, Atime: now, Ctime: now}, data: b}
}

func (f *FS) insert(name string, mode uint32, b []byte) *inode {
	n := f.newInode(mode, b)
	n.Nlink = 1
	if mode&TypeMask == Directory {
		n.Nlink = 2
	}
	f.changeEntry(name, n, 1)
	return n
}

func (i *inode) addChild(name string, child *inode) {
	if i.dir == nil {
		i.dir = &directory{children: make(map[string]*inode)}
	}
	i.dir.children[path.Base(name)] = child
	i.dir.names = nil
}

// The disk root and private tmpfs roots have no visible parent entry.
func entryParent(name string) string {
	dir := path.Dir(name)
	if dir == "/" && (name == "/" || strings.HasPrefix(name, tempRoot)) {
		return ""
	}
	return dir
}

// Moving a subtree changes its absolute paths, but only its root changes parent.
func (f *FS) indexTree(name string, file *inode, add bool) {
	if add {
		f.files[name] = file
	} else {
		delete(f.files, name)
	}
	if file.dir != nil {
		for base, child := range file.dir.children {
			f.indexTree(name+"/"+base, child, add)
		}
	}
}

func (f *FS) changeEntry(name string, file *inode, delta int) {
	f.indexTree(name, file, delta > 0)
	f.dirty = true
	dir := entryParent(name)
	if dir == "" {
		return
	}
	parent := f.files[dir]
	if delta > 0 {
		parent.addChild(name, file)
	} else {
		delete(parent.dir.children, path.Base(name))
		parent.dir.names = nil
	}
	if file.Mode&TypeMask == Directory {
		parent.Nlink = uint32(int(parent.Nlink) + delta)
	}
	parent.Mtime = time.Now().UnixNano()
	parent.Ctime = parent.Mtime
}

func (n *Node) Path() string {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	return n.guestPath()
}

func (n *Node) Stat() Info {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.file != nil {
		if info, err := n.file.Stat(); err == nil {
			return n.host.info(info, n.file)
		}
	} else if n.host != nil {
		root, name := n.hostPath()
		if i, err := root.Lstat(name); err == nil {
			return n.host.infoIn(root, name, i)
		}
	}
	return n.inode.Info
}

func (n *Node) IsDir() bool { return n.Stat().Mode&TypeMask == Directory }

func (f *FS) node(name string) (*Node, error) {
	n := &Node{fs: f, name: name, flags: 2}
	if m := f.guestAt(name); m != nil {
		n.guest, n.alias = m, name
		name = m.backing(name)
		n.name = name
	}
	n.host = f.mountAt(name)
	if n.host != nil {
		info, err := n.host.root.Lstat(n.relative())
		if err != nil {
			return n, err
		}
		n.inode = &inode{Info: n.host.infoAt(n.relative(), info)}
	} else {
		n.inode = f.files[name]
		if n.inode == nil {
			return n, syscall.ENOENT
		}
	}
	return n, nil
}

// A missing final component returns its resolved path for creation. Intermediate
// symlinks must be walked before evaluating "..".
func (f *FS) resolve(name string, follow bool) (*Node, error) {
	if name == "" {
		return nil, syscall.ENOENT
	}
	if name[0] != '/' {
		return nil, syscall.EINVAL
	}
	return f.walk("/", "/", name[1:], follow, 0, nil)
}

// ProcLink follows symlinks into procfs, whose task entries are supplied
// by the caller. Leave ordinary paths to the filesystem operation itself.
func (f *FS) ProcLink(name string, follow bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.guests) == 0 && len(f.mounts) == 0 {
		if n := f.files[name]; n != nil && (!follow || n.Mode&TypeMask != Symlink) {
			return name
		}
	}
	f.walk("/", "/", name, follow, 0, &name)
	return name
}

const (
	NoXDev     = 1
	NoSymlinks = 4
	Beneath    = 8
	InRoot     = 16
	Cached     = 32
)

// ResolveAt walks from an already resolved directory. Keep the last
// component on ENOENT so that O_CREAT can use the resolved parent.
func (f *FS) ResolveAt(root, dir, name string, follow bool, flags uint64) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name == "" {
		return "", syscall.ENOENT
	}
	if flags&(Beneath|InRoot) != 0 {
		root = dir
	}
	if path.IsAbs(name) {
		if flags&Beneath != 0 {
			return "", syscall.EXDEV
		}
		dir = root
	}
	n, err := f.walk(root, dir, name, follow, flags, nil)
	if n == nil {
		return "", err
	}
	return n.guestPath(), err
}

func (f *FS) walk(root, dir, todo string, follow bool, flags uint64, proc *string) (*Node, error) {
	var start *mount
	var guest *GuestMount
	if flags&NoXDev != 0 {
		guest = f.guestAt(dir)
		start = f.mountAt(guest.backing(dir))
	}
	links := 0
	for todo != "" {
		part, rest, more := strings.Cut(todo, "/")
		todo = rest
		switch part {
		case "", ".":
			continue
		case "..":
			if dir == root {
				if flags&Beneath != 0 {
					return nil, syscall.EXDEV
				}
				continue
			}
			dir = path.Dir(dir)
			if flags&NoXDev != 0 && (f.guestAt(dir) != guest || f.mountAt(guest.backing(dir)) != start) {
				return nil, syscall.EXDEV
			}
			continue
		}
		if len(part) > 255 {
			return nil, syscall.ENAMETOOLONG
		}
		name := path.Join(dir, part)
		if flags&Cached != 0 && f.mountAt(f.guestAt(name).backing(name)) != nil {
			return nil, syscall.EAGAIN
		}
		next, err := f.node(name)
		if flags&NoXDev != 0 && next != nil && (next.host != start || next.guest != guest) {
			return nil, syscall.EXDEV
		}
		if err != nil {
			if proc != nil && links > 0 && strings.HasPrefix(next.name, "/proc/") && errors.Is(err, os.ErrNotExist) {
				*proc = name
				if more {
					*proc += "/" + rest
				}
				return nil, err
			}
			if !more && errors.Is(err, os.ErrNotExist) {
				return next, err
			}
			return nil, err
		}
		typ := next.inode.Mode & TypeMask
		if typ == Symlink && (more || follow) {
			links++
			if links > 40 || flags&NoSymlinks != 0 {
				return nil, syscall.ELOOP
			}
			target, err := next.target()
			if err != nil {
				return nil, err
			}
			if target == "" {
				return nil, syscall.ENOENT
			}
			if path.IsAbs(target) {
				if flags&Beneath != 0 {
					return nil, syscall.EXDEV
				}
				dir = root
				if flags&NoXDev != 0 && (f.guestAt(dir) != guest || f.mountAt(guest.backing(dir)) != start) {
					return nil, syscall.EXDEV
				}
			}
			todo = target
			if more {
				todo += "/" + rest
			}
			continue
		}
		if !more {
			return next, nil
		}
		if typ != Directory {
			return nil, syscall.ENOTDIR
		}
		dir = next.guestPath()
	}
	return f.node(dir)
}

func (f *FS) Lookup(name string, follow bool) (*Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.resolve(name, follow)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (f *FS) Open(name string, flags int, mode uint32) (*Node, error) {
	return f.OpenAs(name, flags, mode, 0, 0)
}

// OpenFile translates the SDK's os flags to guest flags. In particular,
// macOS O_CREATE has the same numeric value as Linux O_TRUNC.
func (f *FS) OpenFile(name string, flag int, mode uint32) (*Node, error) {
	flags := flag & (os.O_WRONLY | os.O_RDWR)
	if flag&os.O_CREATE != 0 {
		flags |= oCreate
	}
	if flag&os.O_EXCL != 0 {
		flags |= oExcl
	}
	if flag&os.O_TRUNC != 0 {
		flags |= oTrunc
	}
	if flag&os.O_APPEND != 0 {
		flags |= oAppend
	}
	return f.Open(name, flags, mode)
}

// OpenAs applies the caller's filesystem IDs only to newly created files.
func (f *FS) OpenAs(name string, flags int, mode, uid, gid uint32) (*Node, error) {
	return f.As(uid, gid, false).Open(name, flags, mode)
}

// Creator applies the calling task's filesystem credentials at creation time.
type Creator struct {
	fs       *FS
	uid, gid uint32
	exempt   bool
}

func (f *FS) As(uid, gid uint32, quotaExempt bool) Creator {
	return Creator{f, uid, gid, quotaExempt}
}

func (c Creator) Open(name string, flags int, mode uint32) (*Node, error) {
	c.fs.mu.Lock()
	defer c.fs.mu.Unlock()
	return c.open(name, flags, mode)
}

func (f *FS) openTarget(name string, flags int) (*Node, error) {
	excl := flags&(oCreate|oExcl) == oCreate|oExcl
	n, err := f.resolve(name, !excl && flags&oNoFollow == 0)
	if err != nil {
		if n == nil || !errors.Is(err, os.ErrNotExist) || flags&oCreate == 0 || flags&oDirectory != 0 {
			return nil, err
		}
	} else {
		if excl {
			return nil, syscall.EEXIST
		}
		typ := n.inode.Mode & TypeMask
		if n.inode.Whiteout && flags&oPath == 0 {
			return nil, syscall.ENXIO
		}
		if typ == Symlink && flags&oPath == 0 {
			return nil, syscall.ELOOP
		}
		if flags&oDirectory != 0 && typ != Directory {
			return nil, syscall.ENOTDIR
		}
		if typ == Directory && flags&oTmpfile == 0 && flags&(3|oTrunc|oCreate) != 0 {
			return nil, syscall.EISDIR
		}
	}
	n.flags = flags
	if n.inode == nil || flags&(3|oTrunc) != 0 {
		if err = n.writable(); err != nil {
			return nil, err
		}
	}
	return n, nil
}

func (c Creator) open(name string, flags int, mode uint32) (*Node, error) {
	f, uid, gid := c.fs, c.uid, c.gid
	if flags&oPath != 0 {
		flags &= oPath | oDirectory | oNoFollow
	}
	n, err := f.openTarget(name, flags)
	if err != nil {
		return nil, err
	}
	if n.inode == nil || flags&oTmpfile != 0 {
		if err := n.chargeInode(uid, gid, false, c.exempt); err != nil {
			return nil, err
		}
	}
	if flags&oTmpfile != 0 {
		if n.host != nil {
			return nil, syscall.ENOTSUP
		}
		n.inode = f.newInode(Regular|mode&07777, nil)
		n.inode.UID, n.inode.GID = uid, gid
		n.inode.linkable = flags&oExcl == 0
		n.inode.rootOrphan = n.isRootFile()
		// The descriptor has a display path but no directory entry.
		base := "#" + strconv.FormatUint(n.inode.Ino, 10)
		n.name = path.Join(n.name, base)
		if n.guest != nil {
			n.alias = path.Join(n.alias, base)
		}
	} else if n.host != nil {
		created := n.inode == nil
		if err = n.openHost(mode); err != nil {
			return nil, err
		}
		if created && n.host.owners != "" && (uid != 0 || gid != 0) {
			if err := n.host.setOwner(n.inode.Ino, uid, gid); err != nil {
				n.closeHost()
				return nil, err
			}
			n.inode.UID, n.inode.GID = uid, gid
		}
	} else if n.inode == nil {
		n.inode = f.insert(n.name, Regular|mode&07777, nil)
		n.inode.UID, n.inode.GID = uid, gid
	} else if flags&oTrunc != 0 {
		n.truncate(0)
	}
	f.opened[n] = true
	return n, nil
}

func (f *FS) ReadFile(name string) ([]byte, error) {
	n, err := f.Open(name, 0, 0)
	if err != nil {
		return nil, err
	}
	defer n.Close()
	if data := n.Immutable(); data != nil {
		return bytes.Clone(data), nil
	}
	return n.readFile()
}

func (n *Node) readFile() ([]byte, error) {
	info := n.Stat()
	if info.Mode&TypeMask == Directory {
		return nil, syscall.EISDIR
	}
	return io.ReadAll(io.NewSectionReader(n, 0, info.Size))
}

func (f *FS) WriteFile(name string, b []byte, mode uint32) error {
	// Check the net change under the same lock as the replacement. Opening
	// with O_TRUNC first would destroy the old contents on quota failure.
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.openTarget(name, oCreate|1)
	if err != nil {
		return err
	}
	if n.host != nil {
		return n.writeHostFile(b, mode)
	}
	size := int64(len(b))
	root := n.isRootFile()
	if root {
		if err := n.checkRootReplace(size); err != nil {
			return err
		}
	}
	created := n.inode == nil
	if created {
		if err := n.chargeInode(0, 0, false, false); err != nil {
			return err
		}
		n.inode = f.insert(n.name, Regular|mode&07777, nil)
	}
	if root {
		n.replaceRoot(b)
		return nil
	}
	if !n.admitPages(0, size) {
		err = ErrMemoryLimit
	} else if !n.available(size) {
		err = syscall.ENOSPC
	} else if size > 0 {
		_, err = n.reserve(0, size, false, false)
	}
	if err != nil {
		if created {
			f.unlink(n)
		}
		return err
	}
	n.truncate(size)
	n.writePages(b, 0)
	return nil
}

func (n *Node) writable() error {
	if n.closed {
		return syscall.EBADF
	}
	if n.host != nil && n.host.readonly || n.guest != nil && n.guest.Flags&1 != 0 {
		return syscall.EROFS
	}
	return nil
}

func (n *Node) target() (string, error) {
	if n.inode.Mode&TypeMask != Symlink {
		return "", syscall.EINVAL
	}
	if n.host != nil {
		return n.host.root.Readlink(n.relative())
	}
	return string(n.inode.data), nil
}

func (f *FS) Readlink(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.resolve(name, false)
	if err != nil {
		return "", err
	}
	return n.target()
}

func (f *FS) newName(name string) (*Node, error) {
	n, err := f.resolve(name, false)
	if err == nil {
		return nil, syscall.EEXIST
	}
	if n == nil || !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return n, n.writable()
}

func (f *FS) Symlink(target, name string) error {
	return f.As(0, 0, false).Symlink(target, name)
}

func (c Creator) Symlink(target, name string) error {
	f := c.fs
	f.mu.Lock()
	defer f.mu.Unlock()
	if target == "" {
		return syscall.ENOENT
	}
	n, err := f.newName(name)
	if err != nil {
		return err
	}
	if n.host != nil {
		return n.host.withUsage(false, func() error {
			return n.host.root.Symlink(target, n.relative())
		})
	}
	if err := n.chargeInode(c.uid, c.gid, false, c.exempt); err != nil {
		return err
	}
	i := f.insert(n.name, Symlink|0777, []byte(target))
	i.UID, i.GID = c.uid, c.gid
	return nil
}

func (f *FS) Mkdir(name string, mode uint32) error {
	return f.MkdirAs(name, mode, 0, 0)
}

func (f *FS) MkdirAs(name string, mode, uid, gid uint32) error {
	return f.As(uid, gid, false).Mkdir(name, mode)
}

func (c Creator) Mkdir(name string, mode uint32) error {
	f, uid, gid := c.fs, c.uid, c.gid
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != "" && strings.Trim(name, "/") == "" {
		return syscall.EEXIST
	}
	n, err := f.newName(strings.TrimRight(name, "/"))
	if err != nil {
		return err
	}
	if n.host != nil {
		if err := n.host.root.Mkdir(n.relative(), os.FileMode(mode&0777)); err != nil {
			return err
		}
		return n.host.setOwnerAt(n.relative(), uid, gid)
	}
	if err := n.chargeInode(uid, gid, false, c.exempt); err != nil {
		return err
	}
	i := f.insert(n.name, Directory|mode&07777, nil)
	i.UID, i.GID = uid, gid
	return nil
}

func (f *FS) MkdirAll(name string, mode uint32) error {
	if name == "" || name[0] != '/' {
		return syscall.EINVAL
	}
	for idx := 1; idx <= len(name); idx++ {
		if idx < len(name) && name[idx] != '/' {
			continue
		}
		p := name[:idx]
		n, err := f.Lookup(p, true)
		if errors.Is(err, os.ErrNotExist) {
			err = f.Mkdir(p, mode)
			if err == nil {
				continue
			}
			if errors.Is(err, os.ErrExist) {
				n, err = f.Lookup(p, true)
			}
		}
		if err != nil {
			return err
		}
		if !n.IsDir() {
			return syscall.ENOTDIR
		}
	}
	return nil
}

func (f *FS) Link(old, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.resolve(old, false)
	if err != nil {
		return err
	}
	return f.link(a, name)
}

func (f *FS) LinkNode(a *Node, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.fs.volume != f.volume {
		return syscall.EXDEV
	}
	if a.closed {
		return syscall.EBADF
	}
	if a.inode.Nlink == 0 && !a.inode.linkable {
		return syscall.ENOENT
	}
	if a.host != nil {
		old, err := f.node(a.guestPath())
		if err != nil || old.inode.Ino != a.inode.Ino {
			return syscall.ENOENT
		}
	}
	return f.link(a, name)
}

func (f *FS) link(a *Node, name string) error {
	if a.inode.Mode&TypeMask == Directory {
		return syscall.EPERM
	}
	b, err := f.newName(name)
	if err != nil {
		return err
	}
	if a.host != b.host || a.guest != b.guest || (f.rootQuota != nil || f.admitMemory != nil) && a.isRootFile() != b.isRootFile() {
		return syscall.EXDEV
	}
	if a.host != nil {
		return a.host.withUsage(false, func() error {
			return a.host.root.Link(a.relative(), b.relative())
		})
	}
	a.inode.linkable = false
	a.inode.rootOrphan = false
	a.inode.Nlink++
	a.inode.Ctime = time.Now().UnixNano()
	f.changeEntry(b.name, a.inode, 1)
	return nil
}

func (f *FS) empty(name string) bool {
	dir := f.files[name].dir
	return dir == nil || len(dir.children) == 0
}

func (f *FS) unlink(n *Node) {
	if n.inode.Mode&TypeMask == Directory {
		n.inode.Nlink = 0
	} else {
		n.inode.Nlink--
		n.inode.rootOrphan = n.inode.Nlink == 0 && n.isRootFile()
	}
	n.inode.Ctime = time.Now().UnixNano()
	f.changeEntry(n.name, n.inode, -1)
	n.releaseInode()
}

func (f *FS) busy(name string) bool {
	if name == "/" {
		return true
	}
	for p := range f.mounts {
		if name == p || strings.HasPrefix(p, name+"/") {
			return true
		}
	}
	for _, m := range f.guests {
		if below(m.Target, name) || below(m.Backing, name) {
			return true
		}
	}
	return false
}

func (f *FS) mutationTarget(name string) (*Node, error) {
	if name == "" {
		return nil, syscall.ENOENT
	}
	p := strings.TrimRight(name, "/")
	if p == "" {
		return nil, syscall.EBUSY
	}
	switch path.Base(p) {
	case ".":
		return nil, syscall.EINVAL
	case "..":
		return nil, syscall.ENOTEMPTY
	}
	n, err := f.resolve(p, false)
	if err == nil && p != name && n.inode.Mode&TypeMask != Directory {
		return nil, syscall.ENOTDIR
	}
	return n, err
}

func (f *FS) Remove(name string, dir bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.mutationTarget(name)
	if err != nil {
		return err
	}
	if f.busy(n.name) || n.alias != "" && f.busy(n.alias) {
		return syscall.EBUSY
	}
	if err = n.writable(); err != nil {
		return err
	}
	if n.inode.Mode&TypeMask == Directory {
		if !dir {
			return syscall.EISDIR
		}
		if n.host == nil && !f.empty(n.name) {
			return syscall.ENOTEMPTY
		}
	} else if dir {
		return syscall.ENOTDIR
	}
	return f.removeTarget(n)
}

func (f *FS) removeTarget(n *Node) error {
	if n.host != nil {
		if err := n.resizeHost(nil, 0, func() error {
			return n.host.root.Remove(n.relative())
		}); err != nil {
			return err
		}
		n.host.forget(n.inode)
		return nil
	}
	f.unlink(n)
	return nil
}

const (
	RenameNoReplace = 1
	RenameExchange  = 2
	RenameWhiteout  = 4
)

func (f *FS) Rename(old, name string) error {
	return f.RenameAt2(old, name, 0)
}

func (f *FS) RenameAt2(old, name string, flags uint32) error {
	return f.As(0, 0, false).RenameAt2(old, name, flags)
}

func (c Creator) RenameAt2(old, name string, flags uint32) error {
	f := c.fs
	exchange := flags&RenameExchange != 0
	whiteout := flags&RenameWhiteout != 0
	if flags&^(RenameNoReplace|RenameExchange|RenameWhiteout) != 0 || exchange && flags != RenameExchange {
		return syscall.EINVAL
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.mutationTarget(old)
	if err != nil {
		return err
	}
	b, err := f.mutationTarget(name)
	if err != nil && (exchange || b == nil || !errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if flags&RenameNoReplace != 0 && b.inode != nil {
		return syscall.EEXIST
	}
	if !exchange && strings.HasSuffix(name, "/") && a.inode.Mode&TypeMask != Directory {
		return syscall.ENOTDIR
	}
	if a.host != b.host || a.guest != b.guest || (f.rootQuota != nil || f.admitMemory != nil) && a.isRootFile() != b.isRootFile() {
		return syscall.EXDEV
	}
	if f.busy(a.name) || f.busy(b.name) || a.alias != "" && (f.busy(a.alias) || f.busy(b.alias)) {
		return syscall.EBUSY
	}
	if err = a.writable(); err != nil {
		return err
	}
	if a.inode == b.inode || a.name == b.name {
		return nil
	}
	if strings.HasPrefix(b.name, a.name+"/") || exchange && strings.HasPrefix(a.name, b.name+"/") {
		return syscall.EINVAL
	}
	if a.host != nil {
		if exchange || whiteout {
			return syscall.EOPNOTSUPP
		}
		rename := func() error {
			return a.host.root.Rename(a.relative(), b.relative())
		}
		// A case-only rename on a case-insensitive host may change the
		// directory entry without replacing a file.
		if b.inode != nil && a.inode.Ino == b.inode.Ino {
			if err = a.host.withUsage(false, rename); err != nil {
				return err
			}
		} else {
			if err = b.resizeHost(nil, 0, rename); err != nil {
				return err
			}
			a.host.forget(b.inode)
		}
	} else {
		if !exchange && b.inode != nil {
			if b.inode.Mode&TypeMask == Directory {
				if a.inode.Mode&TypeMask != Directory {
					return syscall.EISDIR
				}
				if !f.empty(b.name) {
					return syscall.ENOTEMPTY
				}
			} else if a.inode.Mode&TypeMask == Directory {
				return syscall.ENOTDIR
			}
		}
		if whiteout {
			if err := a.chargeInode(c.uid, c.gid, false, c.exempt); err != nil {
				return err
			}
		}
		if !exchange && b.inode != nil {
			f.unlink(b)
		}
		f.changeEntry(a.name, a.inode, -1)
		if exchange {
			f.changeEntry(b.name, b.inode, -1)
			f.changeEntry(a.name, b.inode, 1)
			b.inode.Ctime = time.Now().UnixNano()
		}
		f.changeEntry(b.name, a.inode, 1)
		if whiteout {
			i := f.insert(a.name, 0020000, nil)
			i.UID, i.GID, i.Whiteout = c.uid, c.gid, true
		}
		a.inode.Ctime = time.Now().UnixNano()
	}
	for n := range f.opened {
		if n.host != a.host {
			continue
		}
		switch {
		case below(n.name, a.name):
			n.setBacking(b.name + n.name[len(a.name):])
		case exchange && below(n.name, b.name):
			n.setBacking(a.name + n.name[len(b.name):])
		}
	}
	return nil
}

func (n *Node) setBacking(name string) {
	n.name, n.alias = name, ""
	if n.guest != nil && below(name, n.guest.Backing) {
		n.alias = path.Join(n.guest.Target, strings.TrimPrefix(name, n.guest.Backing))
	}
}

func (n *Node) ReadDir() ([]Entry, error) {
	return n.ReadDirAt(0, -1)
}

// ReadDirAt reads up to count entries starting at offset in name order.
// A negative count reads through the end of the directory.
func (n *Node) ReadDirAt(offset, count int64) ([]Entry, error) {
	f := n.fs
	f.mu.Lock()
	defer f.mu.Unlock()
	if n.closed || n.flags&oPath != 0 {
		return nil, syscall.EBADF
	}
	if n.inode.Mode&TypeMask != Directory {
		return nil, syscall.ENOTDIR
	}
	if offset < 0 {
		return nil, syscall.EINVAL
	}
	var entries []Entry
	if n.host != nil {
		var err error
		entries, err = n.readHostDir(offset, count)
		if err != nil {
			return nil, err
		}
	} else {
		dir := n.inode.dir
		if dir == nil || offset >= int64(len(dir.children)) {
			return nil, nil
		}
		if dir.names == nil {
			dir.names = slices.Sorted(maps.Keys(dir.children))
		}
		names := directoryPage(dir.names, offset, count)
		entries = make([]Entry, len(names))
		for i, name := range names {
			entries[i] = Entry{name, dir.children[name].Info}
		}
	}
	if len(f.guests) == 0 && (len(f.mounts) == 0 || n.host != nil && len(f.mounts) == 1) {
		return entries, nil
	}
	// Only resolve child mounts while the path still names this directory.
	parent := n.guestPath()
	if f.guestAt(parent) != n.guest || f.mountAt(n.name) != n.host {
		return entries, nil
	}
	if n.hostDir != nil {
		current, err := n.host.root.Lstat(n.relative())
		if err != nil || !os.SameFile(current, n.hostDir.stat) {
			return entries, nil
		}
	}
	for i, entry := range entries {
		child := path.Join(parent, entry.Name)
		if f.mounts[path.Join(n.name, entry.Name)] == nil && f.guestAt(child) == n.guest {
			continue
		}
		m, err := f.node(child)
		if err != nil {
			return nil, err
		}
		entries[i].Info = m.inode.Info
	}
	return entries, nil
}

func directoryPage(names []string, offset, count int64) []string {
	names = names[min(offset, int64(len(names))):]
	if count >= 0 {
		names = names[:min(count, int64(len(names)))]
	}
	return names
}

// Mknod registers a device node in the in-memory namespace.
func (f *FS) Mknod(name string, mode uint32) error {
	return f.As(0, 0, false).mknod(name, mode, false)
}

func (f *FS) CreateNode(name string, mode uint32) error {
	return f.As(0, 0, false).CreateNode(name, mode)
}

func (c Creator) CreateNode(name string, mode uint32) error {
	return c.mknod(name, mode, true)
}

func (c Creator) mknod(name string, mode uint32, exclusive bool) error {
	f := c.fs
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.resolve(name, false)
	if err == nil {
		if !exclusive && n.inode.Mode&TypeMask == mode&TypeMask {
			return nil
		}
		return syscall.EEXIST
	}
	if n == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if n.host != nil {
		return syscall.EXDEV
	}
	if err := n.writable(); err != nil {
		return err
	}
	if err := n.chargeInode(c.uid, c.gid, false, c.exempt); err != nil {
		return err
	}
	inode := f.insert(n.name, mode, nil)
	inode.UID, inode.GID = c.uid, c.gid
	inode.Whiteout = exclusive && mode&TypeMask == 0020000
	return nil
}

// Executable keeps AT_EMPTY_PATH bound to the opened inode even after unlink.
func (n *Node) Executable() ([]byte, uint64, error) {
	f := n.fs
	f.mu.Lock()
	if n.closed {
		f.mu.Unlock()
		return nil, 0, syscall.EBADF
	}
	if n.host != nil {
		name, ino := n.guestPath(), n.inode.Ino
		f.mu.Unlock()
		r, err := f.Reopen(name, ino, 0)
		if err != nil {
			return nil, 0, err
		}
		defer r.Close()
		if info := r.Stat(); info.Mode&TypeMask != Regular || info.Mode&0111 == 0 || r.guest != nil && r.guest.Flags&8 != 0 {
			return nil, 0, syscall.EACCES
		}
		data, err := r.readFile()
		return data, 0, err
	}
	copy := *n
	return f.executableLocked(&copy)
}

// Executable returns a read-only image for the loader. A nonzero identity is
// stable for the lifetime of this FS and the returned byte length. Host files
// and files with writable page aliases are always read afresh.
func (f *FS) Executable(name string) ([]byte, uint64, error) {
	f.mu.Lock()
	n, err := f.resolve(name, true)
	if err != nil {
		f.mu.Unlock()
		return nil, 0, err
	}
	return f.executableLocked(n)
}

func (f *FS) executableLocked(n *Node) ([]byte, uint64, error) {
	i := n.inode
	if i.Mode&TypeMask != Regular || i.Mode&0111 == 0 || n.guest != nil && n.guest.Flags&8 != 0 {
		f.mu.Unlock()
		return nil, 0, syscall.EACCES
	}
	if data := i.immutable(); data != nil {
		id := i.Ino
		f.mu.Unlock()
		return data, id, nil
	}
	n.flags = 0
	if n.host != nil {
		if err := n.openHost(0); err != nil {
			f.mu.Unlock()
			return nil, 0, err
		}
	}
	f.opened[n] = true
	f.mu.Unlock()
	defer n.Close()
	data, err := n.readFile()
	return data, 0, err
}
