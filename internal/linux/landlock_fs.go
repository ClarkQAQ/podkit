package linux

import (
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// In-memory inodes remain stable through rename, hard links and snapshots.
// Synthetic proc entries and Windows host paths have no stable VFS inode.
type landlockObject struct {
	Inode uint64
	Path  string
}

func landlockNode(n *vfs.Node) landlockObject {
	id := n.Stat().Ino
	if runtime.GOOS == "windows" && id>>63 != 0 {
		return landlockObject{Path: n.Path()}
	}
	return landlockObject{Inode: id}
}

func (t *task) landlockAnchor(f *file) (landlockObject, uint32, bool) {
	if f.node != nil && f.memfd == nil {
		return landlockNode(f.node), f.node.Stat().Mode, true
	}
	if e, ok := t.lookupProc(f.name); ok {
		return landlockObject{Path: e.name}, e.mode, true
	}
	if path.IsAbs(f.name) && f.data != nil {
		return landlockObject{Path: path.Clean(f.name)}, vfs.Regular, true
	}
	return landlockObject{}, 0, false
}

// Each inode on a resolved path can supply additional allowed bits within
// its layer. Every layer must independently allow the requested access.
type landlockDenials [llMaxLayers]uint64

func (t *task) landlockPath(name string) (deny landlockDenials) {
	for i, r := range t.Landlock {
		deny[i] = r.FS | llRefer
	}
	for {
		key := landlockObject{Path: name}
		if e, ok := t.lookupProc(name); ok {
			key.Path = e.name
		} else if n, err := t.fs().Lookup(name, false); err == nil {
			key = landlockNode(n)
		}
		for i, r := range t.Landlock {
			deny[i] &^= r.Paths[key]
		}
		if name == "/" || name == "." {
			return deny
		}
		name = path.Dir(name)
	}
}

func (deny landlockDenials) mask() uint64 {
	var mask uint64
	for _, bits := range deny {
		mask |= bits
	}
	return mask
}

func (t *task) landlockOpen(name string, flags int) (uint64, int64) {
	if len(t.Landlock) == 0 || flags&0x200000 != 0 {
		return 0, 0
	}
	var directory bool
	var created bool
	if e, ok := t.lookupProc(name); ok {
		if e.fd != nil && e.fd.node != nil {
			name = e.fd.node.Path()
			directory = e.fd.node.IsDir()
		} else if e.link != "" && path.IsAbs(e.link) {
			name = e.link
			if n, err := t.fs().Lookup(name, true); err == nil {
				name, directory = n.Path(), n.IsDir()
			}
		} else {
			name, directory = e.name, e.mode&vfs.TypeMask == vfs.Directory
		}
	} else {
		follow := flags&0x8000 == 0 && flags&0xc0 != 0xc0
		n, err := t.fs().Lookup(name, follow)
		if err == nil {
			if flags&0xc0 == 0xc0 {
				return 0, -17
			}
			name, directory = n.Path(), n.IsDir()
		} else if errors.Is(err, fs.ErrNotExist) {
			if flags&64 != 0 {
				name, err = t.fs().ResolveAt("/", "/", name, follow, 0)
				if name == "" {
					return 0, errno(err)
				}
				created = true
			} else if t.virtual(name) == nil && !strings.HasPrefix(name, "/dev/pts/") {
				return 0, -2
			} else {
				name = path.Clean(name)
			}
		} else {
			return 0, errno(err)
		}
	}
	if directory && flags&0x400000 != 0 {
		directory, created = false, true
	}
	deny := t.landlockPath(name).mask()
	var need uint64
	if directory {
		need = llReadDir
	} else {
		if flags&3 != 1 {
			need |= llRead
		}
		if flags&3 != 0 {
			need |= llWrite
		}
		if created {
			need |= llMakeReg
		} else if flags&512 != 0 {
			need |= llTruncate
		}
	}
	if deny&need != 0 {
		return 0, -13
	}
	return deny & (llTruncate | llIoctl), 0
}

func (t *task) landlockExec(name string) bool {
	if len(t.Landlock) == 0 {
		return true
	}
	if n, err := t.fs().Lookup(name, true); err == nil {
		name = n.Path()
	}
	return t.landlockPath(name).mask()&(llExecute|llRead) == 0
}

func landlockMake(mode uint32, whiteout bool) uint64 {
	switch mode & vfs.TypeMask {
	case vfs.Directory:
		return llMakeDir
	case vfs.Symlink:
		return llMakeSym
	case vfs.FIFO:
		return llMakeFIFO
	case 0140000:
		return llMakeSock
	case 0020000:
		if whiteout {
			return llMakeReg
		}
		return llMakeChar
	case 0060000:
		return llMakeBlock
	default:
		return llMakeReg
	}
}

func landlockRemove(directory bool) uint64 {
	if directory {
		return llRemoveDir
	}
	return llRemoveFile
}

func (t *task) landlockParent(name string, access uint64) int64 {
	if len(t.Landlock) == 0 {
		return 0
	}
	name, err := t.fs().ResolveAt("/", "/", name, false, 0)
	if err != nil && name == "" {
		return errno(err)
	}
	if t.landlockPath(path.Dir(name)).mask()&access != 0 {
		return -13
	}
	return 0
}

func (t *task) landlockReferParent(name string, fd, ptr uint64) landlockDenials {
	denied := t.landlockPath(name)
	f := t.fds[int(int32(fd))]
	if f == nil || f.node == nil {
		return denied
	}
	mount := f.node.DisconnectedMountParent()
	if mount == "" {
		return denied
	}
	if raw, ok := t.String(ptr); ok && !path.IsAbs(raw) {
		// A disconnected path is covered by both the new backing hierarchy
		// and the original mount hierarchy, independently in each layer.
		other := t.landlockPath(mount)
		for i := range t.Landlock {
			denied[i] &= other[i]
		}
	}
	return denied
}

func (t *task) landlockRefer(src *vfs.Node, name string, num uint64, args [6]uint64) int64 {
	destination, err := t.fs().ResolveAt("/", "/", name, false, 0)
	if err != nil && destination == "" {
		return errno(err)
	}
	from, to := path.Dir(src.Path()), path.Dir(destination)
	a := t.landlockReferParent(from, args[0], args[1])
	b := t.landlockReferParent(to, args[2], args[3])
	exchange := num == 276 && args[4]&vfs.RenameExchange != 0
	info := src.Stat()
	if b.mask()&landlockMake(info.Mode, info.Whiteout) != 0 {
		return -13
	}
	if num == 276 && args[4]&vfs.RenameWhiteout != 0 && a.mask()&llMakeReg != 0 {
		return -13
	}
	var dst *vfs.Node
	if num != 37 {
		if a.mask()&landlockRemove(src.IsDir()) != 0 {
			return -13
		}
		dst, _ = t.fs().Lookup(destination, false)
		if dst != nil && b.mask()&landlockRemove(dst.IsDir()) != 0 {
			return -13
		}
		if exchange && dst != nil {
			info := dst.Stat()
			if a.mask()&landlockMake(info.Mode, info.Whiteout) != 0 {
				return -13
			}
		}
	}
	if from == to {
		return 0
	}
	if (a.mask()|b.mask())&llRefer != 0 || t.widensAccess(src, a, b) || exchange && dst != nil && t.widensAccess(dst, b, a) {
		return -18
	}
	return 0
}

func (t *task) widensAccess(src *vfs.Node, a, b landlockDenials) bool {
	relevant := uint64(llAllFS)
	if !src.IsDir() {
		relevant = llFile
	}
	object := landlockNode(src)
	for i, r := range t.Landlock {
		if a[i]&^b[i]&^r.Paths[object]&relevant != 0 {
			return true
		}
	}
	return false
}

func (t *task) landlockMount(num, cmd uint64) bool {
	if len(t.Landlock) == 0 {
		return true
	}
	switch num {
	case 39, 40, 41, 429, 442:
		return false
	case 431:
		return cmd != 7 // FSCONFIG_CMD_RECONFIGURE
	}
	return true
}

func (f *file) landlockIoctl(req uint64) bool {
	if f.denied&llIoctl == 0 {
		return true
	}
	switch f.info().Mode & vfs.TypeMask {
	case 0020000, 0060000:
		switch req {
		case 0x5451, 0x5450, 0x5421, 0x5452, 0x5460, 0xc0045877, 0xc0045878, 0xc020660b, 0x1268, 0x40049409, 0x4020940d, 0xc0189436, 0x80111500, 0x80811501:
			return true
		}
		return false
	}
	return true
}
