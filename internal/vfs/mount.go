package vfs

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type mount struct {
	root     *os.Root
	at       string
	readonly bool
	owners   string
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

func (n *Node) openHost(mode uint32) error {
	if n.flags&oPath != 0 {
		return nil
	}
	if n.flags&(3|oTrunc) != 0 || n.inode == nil {
		if err := n.writable(); err != nil {
			return err
		}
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

func (n *Node) readHostDir() ([]Entry, error) {
	d, err := n.host.root.Open(n.relative())
	if err != nil {
		return nil, err
	}
	defer d.Close()
	files, err := d.Readdir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(files))
	for _, item := range files {
		out = append(out, Entry{item.Name(), n.host.infoAt(filepath.Join(n.relative(), item.Name()), item)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
