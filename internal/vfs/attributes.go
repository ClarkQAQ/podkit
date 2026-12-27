package vfs

import (
	"path"
	"strings"
	"syscall"
)

type FileAttrs struct {
	Flags   uint64
	Project uint32
}

func (n *Node) Attributes(set *FileAttrs) (FileAttrs, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.host != nil {
		return FileAttrs{}, syscall.ENOTSUP
	}
	if set != nil {
		if err := n.writable(); err != nil {
			return FileAttrs{}, err
		}
		n.inode.attrs = *set
		n.change()
	}
	return n.inode.attrs, nil
}

// Archive bytes and materialized overlay pages are resident. A sparse hole
// does not count, even when it lies between resident pages.
func (n *Node) CachePages(off, length uint64) (uint64, uint64, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.host != nil {
		return 0, 0, syscall.ENOTSUP
	}
	cached, dirty := n.inode.cachePages(off, length, n.fs.dirty && n.fs.disk.path != "")
	return cached, dirty, nil
}

func (i *inode) cachePages(off, length uint64, trackDirty bool) (uint64, uint64) {
	end := uint64(i.Size)
	if length != 0 && off+length >= off {
		end = min(end, off+length)
	}
	if off >= end {
		return 0, 0
	}
	first, last := off/pageSize, (end-1)/pageSize
	archive := (uint64(len(i.data)) + pageSize - 1) / pageSize
	var cached, dirty uint64
	if archive > first {
		cached = min(archive, last+1) - first
		for pos := range i.holes {
			page := uint64(pos) / pageSize
			if page >= first && page <= last && page < archive {
				cached--
			}
		}
	}
	for pos := range i.pages {
		page := uint64(pos) / pageSize
		if page < first || page > last {
			continue
		}
		if page >= archive {
			cached++
		}
		if trackDirty {
			dirty++
		}
	}
	return cached, dirty
}

func (f *FS) PathByInode(ino uint64, m GuestMount, root string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := m.Backing
	if base == "" {
		base = m.Target
	}
	for name, i := range f.files {
		if i.Ino != ino || base != "/" && !below(name, base) {
			continue
		}
		s := path.Join(m.Target, strings.TrimPrefix(name, base))
		if root != "" && !below(s, root) {
			continue
		}
		if f.guestAt(s).backing(s) == name && f.mountAt(s) == nil {
			return s
		}
	}
	return ""
}
