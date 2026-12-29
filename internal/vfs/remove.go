package vfs

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
)

// RemoveAll checks the parent against the mount table before removing any
// descendants. Following a symlink here could delete an unrelated tree.
func (f *FS) RemoveAll(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.mutationTarget(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if f.busy(n.name) || n.alias != "" && f.busy(n.alias) {
		return syscall.EBUSY
	}
	if err := n.writable(); err != nil {
		return err
	}
	return f.walkTree(n, f.removeTarget)
}

func (f *FS) walkTree(n *Node, visit func(*Node) error) error {
	if n.inode.Mode&TypeMask == Directory {
		if n.host != nil {
			entries, err := fs.ReadDir(n.host.root.FS(), filepath.ToSlash(n.relative()))
			if err != nil {
				return err
			}
			for _, e := range entries {
				child, err := f.node(n.name + "/" + e.Name())
				if err != nil {
					return err
				}
				if err := f.walkTree(child, visit); err != nil {
					return err
				}
			}
		} else if n.inode.dir != nil {
			for entry, child := range n.inode.dir.children {
				if err := f.walkTree(&Node{fs: f, name: n.name + "/" + entry, inode: child, guest: n.guest}, visit); err != nil {
					return err
				}
			}
		}
	}
	return visit(n)
}

// CheckMoveSource compares inode identities so an alias or hard link outside
// the tree cannot hide a writer. The caller holds the CPU lock throughout.
func (f *FS) CheckMoveSource(name string, mappings func() map[*[pageSize]byte]struct{}) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.mutationTarget(name)
	if err != nil {
		return err
	}
	if f.busy(n.name) || n.alias != "" && f.busy(n.alias) {
		return syscall.EBUSY
	}
	writers := make(map[uint64]bool)
	for h := range f.opened {
		if h.host == n.host && h.flags&3 != 0 && h.flags&oPath == 0 {
			writers[h.inode.Ino] = true
		}
	}
	var pages map[*[pageSize]byte]struct{}
	if n.host == nil && len(f.shared) != 0 {
		pages = mappings()
	}
	if len(writers) == 0 && len(pages) == 0 {
		return nil
	}
	return f.walkTree(n, func(entry *Node) error {
		if writers[entry.inode.Ino] {
			return syscall.EBUSY
		}
		for off := range f.shared[entry.inode] {
			p := entry.inode.pages[off]
			if p != nil {
				if _, ok := pages[(*[pageSize]byte)(p)]; ok {
					return syscall.EBUSY
				}
			}
		}
		return nil
	})
}
