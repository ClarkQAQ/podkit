package linux

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const (
	atCWD        = 0xffffff9c
	atNoFollow   = 0x100
	atEAccess    = 0x200
	atEmptyPath  = 0x1000
	fdFailFSRoot = -10004
	failFSRoot   = "failfs:/"
	unreachable  = "(unreachable)"
)

// A descriptor-based root change leaves the working directory attached
// to its original location, even when it is outside the new root.
func (t *task) cwdPath() string {
	if t.Dir == failFSRoot {
		return failFSRoot
	}
	if dir, ok := strings.CutPrefix(t.Dir, unreachable); ok {
		return dir
	}
	return path.Join("/", t.Root, t.Dir)
}

func (t *task) setDirectory(name string) {
	switch {
	case name == failFSRoot:
		t.Dir = failFSRoot
	case t.Root != "" && name != t.Root && !strings.HasPrefix(name, t.Root+"/"):
		t.Dir = unreachable + name
	default:
		t.Dir = t.guestPath(name)
	}
	t.syncFSState()
}

func (t *task) getcwd() string {
	if t.Dir != failFSRoot {
		return t.Dir
	}
	if t.Root == failFSRoot {
		return "/"
	}
	return unreachable + "/"
}

func (t *task) guestPath(s string) string {
	if t.Root != "" {
		if s == t.Root {
			return "/"
		}
		if strings.HasPrefix(s, t.Root+"/") {
			return s[len(t.Root):]
		}
	}
	return s
}

func (t *task) resolveName(fd uint64, s string, follow bool, flags uint64) (string, int64) {
	if s == "" {
		return "", -2
	}
	root := t.Root
	if root == "" {
		root = "/"
	}
	dir := root
	if !path.IsAbs(s) || flags&vfs.InRoot != 0 {
		if int32(fd) == -100 {
			dir = t.cwdPath()
		} else {
			f := t.fds[int(fd)]
			if f == nil {
				return "", -9
			}
			if f.info().Mode&vfs.TypeMask != vfs.Directory {
				if e, ok := t.lookupProc(f.name); !ok || e.mode&vfs.TypeMask != vfs.Directory {
					return "", -20
				}
			}
			dir = f.name
			if f.node != nil {
				dir = f.node.Path()
			}
		}
	} else if flags&vfs.Beneath != 0 {
		return "", -18
	}
	if dir == failFSRoot {
		return "", -95
	}
	name := strings.TrimSuffix(dir, "/") + "/" + strings.TrimLeft(s, "/")
	if t.Root == "" && flags&(vfs.NoSymlinks|vfs.InRoot|vfs.Beneath) == 0 {
		name = t.fs().ProcLink(name, follow)
	}
	if follow && (strings.HasSuffix(name, "/root") || strings.HasSuffix(name, "/cwd")) {
		if e, ok := t.lookupProc(name); ok && e.link == failFSRoot {
			return "", -95
		}
	}
	if t.Root == "" && flags == 0 {
		return name, 0
	}
	if t.Root == "" && strings.HasPrefix(name, "/proc/") {
		if e, ok := t.lookupProc(name); ok {
			if follow && (e.link != "" || e.fd != nil) && flags&14 != 0 {
				return "", -40
			}
			if flags&vfs.NoXDev != 0 && !strings.HasPrefix(dir+"/", "/proc/") {
				return "", -18
			}
			if !strings.Contains(name, "/../") {
				return name, 0
			}
		}
	}
	name, err := t.fs().ResolveAt(root, dir, s, follow, flags)
	if root == failFSRoot && strings.HasPrefix(name, failFSRoot) {
		return "", -95
	}
	if err != nil && !(name != "" && errors.Is(err, fs.ErrNotExist)) {
		return "", errno(err)
	}
	return name, 0
}

func (t *task) resolvePath(fd, ptr uint64, follow bool) (string, int64) {
	s, ok := t.String(ptr)
	if !ok {
		return "", -14
	}
	return t.resolveName(fd, s, follow, 0)
}

// An empty path names the open file itself, even after unlink or rename.
func (t *task) atTarget(fd, ptr, flags uint64) (string, *file, int64) {
	s, ok := t.String(ptr)
	if !ok && (ptr != 0 || flags&atEmptyPath == 0) {
		return "", nil, -14
	}
	if s == "" && flags&atEmptyPath != 0 {
		if int32(fd) != -100 {
			f := t.fds[int(int32(fd))]
			if f == nil {
				return "", nil, -9
			}
			return "", f, 0
		}
		s = "."
	}
	name, code := t.resolveName(fd, s, flags&atNoFollow == 0, 0)
	return name, nil, code
}

func (t *task) accessAt(fd, ptr uint64, mode, flags uint32) int64 {
	if mode&^7 != 0 || flags&^(atEmptyPath|atNoFollow|atEAccess) != 0 {
		return -22
	}
	if ptr == 0 {
		return -14
	}
	name, f, code := t.atTarget(fd, ptr, uint64(flags))
	if code != 0 {
		return code
	}
	var info vfs.Info
	if f != nil {
		info = f.info()
	} else if entry, ok := t.lookupProc(name); ok {
		info = entry.info(flags&atNoFollow == 0)
	} else if t.virtual(name) != nil {
		return 0
	} else {
		n, err := t.fs().Lookup(name, flags&atNoFollow == 0)
		if err != nil {
			return errno(err)
		}
		info = n.Stat()
	}
	return t.checkAccess(info, mode, flags&atEAccess != 0)
}

func (t *task) atPath(fd, ptr uint64, follow bool) string {
	name, _ := t.resolvePath(fd, ptr, follow)
	return name
}

func (t *task) at(fd, ptr uint64) string { return t.atPath(fd, ptr, true) }

func (t *task) openAt(fd, ptr, flags, mode, resolve uint64) int64 {
	s, ok := t.String(ptr)
	if !ok {
		return -14
	}
	name, err := t.resolveName(fd, s, flags&0x8000 == 0 && flags&0xc0 != 0xc0, resolve)
	if err != 0 {
		return err
	}
	if flags&0x400000 != 0 && (flags&0x4000 == 0 || flags&3 == 0 || flags&64 != 0) {
		return -22
	}
	return t.open(name, int(flags), uint32(mode))
}

func (t *task) linkAt(args [6]uint64) int64 {
	fd, ptr, flags := args[0], args[1], args[4]
	const atSymlinkFollow = 0x400
	if flags&^(atEmptyPath|atSymlinkFollow) != 0 {
		return -22
	}
	if ptr == 0 {
		return -14
	}
	follow := flags&atSymlinkFollow != 0
	if !follow {
		flags |= atNoFollow
	}
	old, f, code := t.atTarget(fd, ptr, flags)
	if code != 0 {
		return code
	}
	name, code := t.resolvePath(args[2], args[3], false)
	if code != 0 {
		return code
	}
	if f == nil && !follow && len(t.Landlock) == 0 {
		return t.pathResult(name, inCreate, t.fs().Link(old, name))
	}
	if follow && f == nil {
		if entry, ok := t.lookupProc(old); ok && entry.fd != nil {
			if !t.landlockTrace(entry.task) {
				return -13
			}
			f = entry.fd
		}
	}
	var src *vfs.Node
	if f != nil {
		src = f.node
		if src == nil {
			return -18
		}
	} else {
		var err error
		src, err = t.fs().Lookup(old, follow)
		if err != nil {
			return errno(err)
		}
	}
	if len(t.Landlock) != 0 {
		if err := t.landlockRefer(src, name, 37, args); err != 0 {
			return err
		}
	}
	return t.pathResult(name, inCreate, t.fs().LinkNode(src, name))
}

func (t *task) openat2(fd, ptr, how, size uint64) int64 {
	var data [24]byte
	if err := t.readStruct(how, size, 24, data[:]); err != 0 {
		return err
	}
	flags, mode, resolve := le.Uint64(data[:]), le.Uint64(data[8:]), le.Uint64(data[16:])
	if t.isX86() {
		flags = x86FileFlags(flags)
	}
	if flags&^0x7fffc3 != 0 || mode&^07777 != 0 || resolve&^63 != 0 || resolve&24 == 24 {
		return -22
	}
	if flags&0x200000 != 0 && flags&^0x28c000 != 0 || flags&0x400040 == 0 && mode != 0 || flags&0x4040 == 0x4040 {
		return -22
	}
	if resolve&vfs.Cached != 0 && flags&0x400240 != 0 {
		return -11
	}
	return t.openAt(fd, ptr, flags, mode, resolve)
}

func (t *task) syncFSState() {
	if t.FSGroup == 0 {
		return
	}
	for _, p := range t.tasks {
		if p.FSGroup == t.FSGroup {
			p.Root, p.Dir, p.Umask = t.Root, t.Dir, t.Umask
		}
	}
}

func (t *task) changeRoot(ptr uint64) int64 {
	name, code := t.resolvePath(atCWD, ptr, true)
	if code != 0 {
		return code
	}
	n, err := t.fs().Lookup(name, true)
	if err != nil {
		return errno(err)
	}
	if !n.IsDir() {
		return -20
	}
	if code := t.checkAccess(n.Stat(), 1, true); code != 0 {
		return code
	}
	if !t.hasCapability(capSysChroot) {
		return -1
	}
	cwd := t.cwdPath()
	t.Root = strings.TrimSuffix(n.Path(), "/")
	t.Dir = "/"
	if strings.HasPrefix(cwd, t.Root+"/") {
		t.Dir = t.guestPath(cwd)
	}
	t.syncFSState()
	return 0
}

func (t *task) directoryFD(fd int32) (string, int64) {
	if fd == fdFailFSRoot {
		return failFSRoot, 0
	}
	f := t.fds[int(fd)]
	if f == nil {
		return "", -9
	}
	name, info := f.name, f.info()
	if f.node != nil {
		name = f.node.Path()
	} else if e, ok := t.lookupProc(name); ok {
		info = e.info(false)
	}
	if info.Mode&vfs.TypeMask != vfs.Directory {
		return "", -20
	}
	if code := t.checkAccess(info, 1, true); code != 0 {
		return "", code
	}
	return name, 0
}

func (t *task) checkAccess(info vfs.Info, mode uint32, effective bool) int64 {
	user, group := t.ids(false), t.ids(true)
	uid, gid := user.Real, group.Real
	if effective {
		uid, gid = user.FS, group.FS
	}
	if uid == 0 {
		if mode&1 != 0 && info.Mode&vfs.TypeMask == vfs.Regular && info.Mode&0111 == 0 {
			return -13
		}
		return 0
	}
	if uid == info.UID {
		mode <<= 6
	} else if gid == info.GID || slices.Contains(t.Groups, info.GID) {
		mode <<= 3
	}
	if info.Mode&mode != mode {
		return -13
	}
	return 0
}

func (t *task) fchroot(fd int32, flags uint32) int64 {
	if flags != 0 {
		return -22
	}
	root, err := t.directoryFD(fd)
	if err != 0 {
		return err
	}
	if !t.hasCapability(capSysChroot) {
		if fd != fdFailFSRoot || !t.NoNewPrivs {
			return -1
		}
		if t.FSGroup != 0 {
			for _, peer := range t.tasks {
				if peer != t && !peer.Exited && peer.FSGroup == t.FSGroup {
					return -22
				}
			}
		}
		if t.Root != "" {
			return -1
		}
	}
	cwd := t.cwdPath()
	if root == "/" {
		root = ""
	}
	t.Root = root
	t.setDirectory(cwd)
	return 0
}
