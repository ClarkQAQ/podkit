package vfs

import (
	"maps"
	"slices"
	"strings"
	"syscall"
)

// SetRootFSSize applies an explicit limit when opening a disk. Nil inherits the
// saved value, and zero removes the limit without removing any file data.
func (f *FS) SetRootFSSize(limit *int64) error {
	if limit == nil {
		return nil
	}
	if *limit < 0 {
		return syscall.EINVAL
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if *limit == f.rootSize() {
		return nil
	}
	if *limit == 0 {
		f.rootQuota = nil
	} else if f.rootQuota == nil {
		f.loadRootQuota(*limit, nil)
	} else {
		f.rootQuota.limit = uint64(*limit)
	}
	f.dirty = true
	return nil
}

func (f *FS) rootSize() int64 {
	if f.rootQuota == nil {
		return 0
	}
	return int64(f.rootQuota.limit)
}

func (q *quotaState) remaining() uint64 {
	return q.limit - min(q.limit, q.used)
}

func rootPath(name string) bool {
	return !strings.HasPrefix(name, tempRoot) && !below(name, "/dev/shm")
}

func (n *Node) isRootFile() bool {
	return n.host == nil && rootPath(n.name)
}

func (n *Node) pageQuota() *quotaState {
	if n.fs.rootQuota != nil && n.isRootFile() {
		return n.fs.rootQuota
	}
	return n.quotas()
}

func (n *Node) HasPageQuota() bool {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	return n.pageQuota() != nil
}

// FileMapping keeps one inode handle across all shared aliases. A page
// can be punched or discarded as soon as its own last alias disappears.
type FileMapping struct {
	node *Node
	refs map[int64]int
}

// HoldMapping reserves references before remap replaces the old page table.
func (f *FS) HoldMapping(ino uint64, off int64, count int) *FileMapping {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := f.rootQuota
	if q == nil {
		return nil
	}
	if _, ok := q.Allocated[ino]; !ok {
		return nil
	}
	m := q.mappings[ino]
	if m == nil {
		for i := range f.shared {
			if i.Ino == ino {
				n := &Node{fs: f, inode: i}
				f.opened[n] = true
				m = &FileMapping{node: n, refs: make(map[int64]int)}
				if q.mappings == nil {
					q.mappings = make(map[uint64]*FileMapping)
				}
				q.mappings[ino] = m
				break
			}
		}
	}
	if m != nil {
		for j := range count {
			m.refs[off+int64(j)*pageSize]++
		}
	}
	return m
}

func (m *FileMapping) RetainPage(off int64) {
	m.node.fs.mu.Lock()
	m.refs[off]++
	m.node.fs.mu.Unlock()
}

func (m *FileMapping) ReleasePage(off int64) {
	n := m.node
	f, i := n.fs, n.inode
	f.mu.Lock()
	defer f.mu.Unlock()
	m.refs[off]--
	if m.refs[off] != 0 {
		return
	}
	delete(m.refs, off)
	f.checkSharedPage(i, off)
	delete(f.shared[i], off)
	if off >= i.Size {
		delete(i.pages, off)
	}
	if len(m.refs) == 0 {
		delete(f.shared, i)
		delete(f.rootQuota.mappings, i.Ino)
		delete(f.opened, n)
		n.releaseInode()
	}
}

// Only guest descriptors and mappings survive a machine restore. Discard
// charges for unlinked files that were held solely by external SDK handles.
func (f *FS) ReleaseRootOrphans() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rootQuota == nil {
		return
	}
	for ino, i := range f.orphans {
		if _, ok := f.rootQuota.Allocated[ino]; ok {
			(&Node{fs: f, inode: i}).releaseInode()
		}
	}
}

// Truncation drops charges past EOF, but active MAP_SHARED pages retain
// their addresses. Re-admit them before growth makes the bytes visible.
func (n *Node) reserveGrowth(start, end int64, partial, exempt bool) (int64, error) {
	i, q := n.inode, n.fs.rootQuota
	var old []quotaExtent
	var used uint64
	changed := false
	if q != nil && start > i.Size && n.isRootFile() {
		for off := range n.fs.shared[i] {
			if off < i.Size || off >= start {
				continue
			}
			if !changed {
				old, used, changed = slices.Clone(q.Allocated[i.Ino]), q.used, true
			}
			if _, err := n.reserve(off, off+1, false, false); err != nil {
				q.Allocated[i.Ino], q.used = old, used
				return start, err
			}
		}
	}
	if start == end {
		return end, nil
	}
	end, err := n.reserve(start, end, partial, exempt)
	if end == start && changed {
		q.Allocated[i.Ino], q.used = old, used
	}
	return end, err
}

// Materialized pages come from the disk or snapshot. Reservations also cover
// fallocate ranges that have no backing bytes yet, including past EOF.
func (f *FS) loadRootQuota(limit int64, reservations map[uint64][]quotaExtent) {
	q := &quotaState{limit: uint64(limit), Allocated: make(map[uint64][]quotaExtent)}
	f.rootQuota = q
	add := func(i *inode) {
		if i.Mode&TypeMask != Regular || q.Allocated[i.Ino] != nil {
			return
		}
		if ranges := reservations[i.Ino]; len(ranges) != 0 {
			q.Allocated[i.Ino] = ranges
			q.used += q.chargedBytes(i.Ino)
			return
		}
		if i.extents != nil && i.extents.dense {
			pages := rootPages(i.Size)
			q.Allocated[i.Ino] = []quotaExtent{{0, pages}}
			q.used += uint64(pages) * pageSize
			return
		}
		if len(i.pages) == 0 {
			return
		}
		var ranges []quotaExtent
		for _, off := range slices.Sorted(maps.Keys(i.pages)) {
			if off >= i.Size {
				break
			}
			page := off / pageSize
			if last := len(ranges) - 1; last >= 0 && ranges[last].End == page {
				ranges[last].End++
			} else {
				ranges = append(ranges, quotaExtent{page, page + 1})
			}
			q.used += pageSize
		}
		q.Allocated[i.Ino] = ranges
	}
	for name, i := range f.files {
		if rootPath(name) {
			add(i)
		}
	}
	for n := range f.opened {
		if n.isRootFile() {
			add(n.inode)
		}
	}
	for ino, i := range f.orphans {
		if i.rootOrphan || reservations[ino] != nil {
			add(i)
		}
	}
}

func rootPages(size int64) int64 {
	return int64((uint64(size) + pageSize - 1) / pageSize)
}

// Caller holds the volume lock across the check and the replacement. Reusing
// the old allocation is permitted even after lowering a limit below usage.
func (n *Node) checkRootReplace(size int64) error {
	q := n.fs.rootQuota
	if q != nil && n.isRootFile() {
		available := q.remaining()
		if n.inode != nil {
			available += q.chargedBytes(n.inode.Ino)
		}
		if uint64(rootPages(size))*pageSize > available {
			return syscall.ENOSPC
		}
	}
	return nil
}

func (n *Node) replaceRoot(data []byte) {
	size := int64(len(data))
	n.truncate(0)
	if size != 0 {
		if q := n.fs.rootQuota; q != nil {
			pages := rootPages(size)
			q.Allocated[n.inode.Ino] = []quotaExtent{{0, pages}}
			q.used += uint64(pages) * pageSize
		}
		n.resize(size)
		n.writePages(data, 0)
	}
}

// A partial punch may copy an archive page. A whole punched page only needs
// a hole marker unless a live mapping still points at its storage.
func (n *Node) punchRoot(start, end, first, last int64) error {
	q, i := n.fs.rootQuota, n.inode
	old, used := slices.Clone(q.Allocated[i.Ino]), q.used
	n.freePages(first, last)
	retain := func(off int64) {
		_, added, _ := q.allocate(i.Ino, off, off+1, pageSize, false, syscall.ENOSPC)
		q.used += added
	}
	for off := range n.fs.shared[i] {
		if off < i.Size && off/pageSize >= first && off/pageSize < last {
			retain(off)
		}
	}
	archiveEnd := min(end, int64(len(i.data)))
	if start < archiveEnd {
		for _, off := range []int64{start, archiveEnd - 1} {
			base := off &^ (pageSize - 1)
			if (base/pageSize < first || base/pageSize >= last) && !i.holes[base] {
				retain(base)
			}
		}
	}
	if q.used > max(used, q.limit) {
		q.Allocated[i.Ino], q.used = old, used
		return syscall.ENOSPC
	}
	for p := first; p < min(last, rootPages(archiveEnd)); p++ {
		off := p * pageSize
		if _, shared := n.fs.shared[i][off]; !shared {
			if i.holes == nil {
				i.holes = make(map[int64]bool)
			}
			i.holes[off] = true
		}
	}
	if used != q.used {
		n.fs.dirty = true
	}
	return nil
}
