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
	at       string
	readonly bool
	owners   string
}

type hostDirectory struct {
	root  *os.Root
	names []string
	stat  os.FileInfo
}

func (f *FS) Mount(host, guest string, readonly bool) error {
	return f.mount(host, guest, readonly, "")
}

func (f *FS) mount(host, guest string, readonly bool, owners string) error {
	root, err := os.OpenRoot(host)
	if err != nil {
		return err
	}
	if err = f.MkdirAll(guest, 0755); err != nil {
		root.Close()
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.resolve(guest, true)
	if err != nil {
		root.Close()
		return err
	}
	if f.busy(n.name) {
		root.Close()
		return syscall.EBUSY
	}
	f.mounts[n.name] = &mount{root: root, at: n.name, readonly: readonly, owners: owners}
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
	if n.hostDir != nil {
		n.hostDir.names = nil
		return n.hostDir.root.Close()
	}
	if n.file != nil {
		return n.file.Close()
	}
	return nil
}

func (n *Node) openHost(mode uint32) error {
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
	file, err := n.host.root.OpenFile(n.relative(), flags, os.FileMode(mode&0777))
	if err != nil {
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
