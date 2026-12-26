package vfs

import (
	"bytes"
	"maps"
	"slices"
	"syscall"
)

// Guest attributes follow the inode, including through hard links and snapshots.
func (n *Node) Xattr(name string) ([]byte, bool, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.host != nil {
		return nil, false, syscall.ENOTSUP
	}
	if name == "" {
		var data []byte
		for _, key := range slices.Sorted(maps.Keys(n.inode.xattrs)) {
			data = append(data, key...)
			data = append(data, 0)
		}
		return data, true, nil
	}
	v, ok := n.inode.xattrs[name]
	return bytes.Clone(v), ok, nil
}

func (n *Node) SetXattr(name string, value []byte, flags uint32, remove bool) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.host != nil {
		return syscall.ENOTSUP
	}
	if err := n.writable(); err != nil {
		return err
	}
	_, exists := n.inode.xattrs[name]
	if flags&1 != 0 && exists {
		return syscall.EEXIST
	}
	if (remove || flags&2 != 0) && !exists {
		return syscall.ENOENT
	}
	if remove {
		delete(n.inode.xattrs, name)
	} else {
		if n.inode.xattrs == nil {
			n.inode.xattrs = map[string][]byte{}
		}
		n.inode.xattrs[name] = bytes.Clone(value)
	}
	n.change()
	return nil
}
