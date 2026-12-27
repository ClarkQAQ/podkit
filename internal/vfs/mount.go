package vfs

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

type mount struct {
	root     *os.Root
	refs     int // One per open handle plus one while mounted, under the filesystem lock.
	at       string
	readonly bool
	owners   string
	usage    hostUsage
}

type hostDirectory struct {
	root  *os.Root
	names []string
	stat  os.FileInfo
}

func (f *FS) Mount(host, guest string, readonly bool) error {
	return f.MountWithSize(host, guest, readonly, nil)
}

func (f *FS) MountWithSize(host, guest string, readonly bool, size *int64) error {
	root, err := os.OpenRoot(host)
	if err != nil {
		return err
	}
	m := &mount{root: root, readonly: readonly}
	return f.mount(guest, m, size, m.scanUsage)
}

func (f *FS) mount(guest string, m *mount, size *int64, init func() error) (err error) {
	defer func() {
		if err != nil && m.root != nil {
			m.root.Close()
		}
	}()
	if size != nil {
		if *size < 0 {
			return syscall.EINVAL
		}
		m.usage.limit = *size
	}
	if err := f.MkdirAll(guest, 0755); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.resolve(guest, true)
	if err != nil {
		return err
	}
	if f.busy(n.name) {
		return syscall.EBUSY
	}
	m.at = n.name
	if err := init(); err != nil {
		return err
	}
	m.refs = 1
	f.mounts[n.name] = m
	return nil
}

func (f *FS) Unmount(guest string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.resolve(guest, true)
	if err != nil {
		return err
	}
	m := f.mounts[n.name]
	if m == nil {
		return syscall.EINVAL
	}
	for at := range f.mounts {
		if strings.HasPrefix(at, n.name+"/") {
			return syscall.EBUSY
		}
	}
	delete(f.mounts, n.name)
	return m.release()
}

// Detached handles still need the original root to refresh their quota.
func (m *mount) release() error {
	m.refs--
	if m.refs != 0 {
		return nil
	}
	return m.root.Close()
}

func (f *FS) mountAt(name string) *mount {
	var best *mount
	for prefix, m := range f.mounts {
		if (best == nil || len(prefix) > len(best.at)) && (name == prefix || strings.HasPrefix(name, prefix+"/")) {
			best = m
		}
	}
	return best
}

func (n *Node) relative() string {
	if n.name == n.host.at {
		return "."
	}
	return filepath.FromSlash(n.name[len(n.host.at)+1:])
}

func (n *Node) hostPath() (*os.Root, string) {
	if n.hostDir != nil {
		return n.hostDir.root, "."
	}
	return n.host.root, n.relative()
}

func (n *Node) closeHost() error {
	var err error
	if n.hostDir != nil {
		n.hostDir.names = nil
		err = n.hostDir.root.Close()
	} else if n.file != nil {
		err = n.file.Close()
	} else if n.host == nil || n.flags&oPath == 0 {
		return nil // A lookup borrows the mount without opening it.
	}
	return errors.Join(err, n.host.release())
}

func (n *Node) openHost(mode uint32) (err error) {
	defer func() {
		if err == nil {
			n.host.refs++
		}
	}()
	if n.flags&oPath != 0 {
		return nil
	}
	if n.flags&(3|oTrunc) != 0 || n.inode == nil {
		if err := n.writable(); err != nil {
			return err
		}
	}
	if n.inode != nil && n.inode.Mode&TypeMask == Directory {
		if n.flags&(3|oTrunc) != 0 {
			return syscall.EISDIR
		}
		root, err := n.host.root.OpenRoot(n.relative())
		if err != nil {
			return err
		}
		info, err := root.Stat(".")
		if err != nil {
			root.Close()
			return err
		}
		n.hostDir = &hostDirectory{root: root}
		n.inode = &inode{Info: n.host.infoIn(root, ".", info)}
		return nil
	}
	flags := n.flags & 3
	if n.flags&oCreate != 0 && !n.host.readonly {
		flags |= os.O_CREATE
	}
	if n.flags&oExcl != 0 {
		flags |= os.O_EXCL
	}
	if n.flags&oTrunc != 0 {
		flags |= os.O_TRUNC
	}
	// os.File rejects WriteAt forever if opened with O_APPEND. The guest
	// can switch append mode off again on the same open description.
	var file *os.File
	open := func() error {
		var err error
		file, err = n.host.root.OpenFile(n.relative(), flags, os.FileMode(mode&0777))
		return err
	}
	if flags&os.O_TRUNC != 0 {
		err = n.resizeHost(nil, 0, open)
	} else if flags&os.O_CREATE != 0 && n.host.owners != "" {
		err = n.host.withUsage(false, open)
	} else {
		err = open()
	}
	if err != nil {
		if file != nil {
			file.Close()
		}
		return err
	}
	info, err := file.Stat()
	if err == nil && n.flags&oAppend != 0 {
		err = setHostAppend(file, true)
	}
	if err != nil {
		file.Close()
		return err
	}
	n.inode = &inode{Info: n.host.info(info, file)}
	n.file = file
	return nil
}

func (n *Node) readHostDir(offset, count int64) ([]Entry, error) {
	dir := n.hostDir
	if dir == nil {
		// Lookup borrows a path and owns no host descriptor.
		root, err := n.host.root.OpenRoot(n.relative())
		if err != nil {
			return nil, err
		}
		defer root.Close()
		dir = &hostDirectory{root: root}
	}
	stat, err := dir.root.Stat(".")
	if err != nil {
		return nil, err
	}
	// Cache only names. Contents and ownership can change without a
	// directory timestamp change. Rewinding always starts a fresh listing.
	cached := offset != 0 && dir.names != nil && dir.stat.ModTime().Equal(stat.ModTime()) &&
		hostInfo(dir.stat, nil).Ctime == hostInfo(stat, nil).Ctime
	if !cached {
		file, err := dir.root.Open(".")
		if err != nil {
			return nil, err
		}
		names, err := file.Readdirnames(-1)
		file.Close()
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		dir.names, dir.stat = names, stat
	}
	names := directoryPage(dir.names, offset, count)
	out := make([]Entry, 0, len(names))
	for _, name := range names {
		fi, err := dir.root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			dir.names = nil
			// Coarse timestamps can hide a deletion. Retry a stale page
			// once so a missing name cannot masquerade as EOF.
			if cached {
				return n.readHostDir(offset, count)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, Entry{name, n.host.infoIn(dir.root, name, fi)})
	}
	return out, nil
}
