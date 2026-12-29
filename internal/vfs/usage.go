package vfs

import (
	"fmt"
	"syscall"
)

var ErrMemoryLimit = fmt.Errorf("guest resident memory limit exceeded: %w", syscall.ENOMEM)

// MemoryPages includes unlinked tmpfs files held open through a descriptor.
// The memory admission path already holds the volume lock.
func (f *FS) MemoryPages(out map[*[pageSize]byte]struct{}, locked bool) {
	if !locked {
		f.mu.Lock()
		defer f.mu.Unlock()
	}
	add := func(i *inode) {
		for _, p := range i.pages {
			out[(*[pageSize]byte)(p)] = struct{}{}
		}
	}
	for name, i := range f.files {
		if !rootPath(name) {
			add(i)
		}
	}
	for n := range f.opened {
		if n.host == nil && !n.isRootFile() {
			add(n.inode)
		}
	}
}

func (f *FS) StorageUsage() (used, limit int64, volumes map[string]int64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q := f.rootQuota; q != nil {
		used, limit = int64(q.used), int64(q.limit)
	} else {
		seen := make(map[*inode]bool)
		for name, n := range f.files {
			if rootPath(name) && !seen[n] && n.allocatedPages() > 0 {
				seen[n] = true
				used += n.allocatedPages() * pageSize
			}
		}
	}
	volumes = make(map[string]int64)
	for at, m := range f.mounts {
		if m.owners == "" {
			continue
		}
		if m.usage.limit == 0 || m.usage.stale() {
			if err = m.measureUsage(); err != nil {
				return
			}
		}
		volumes[at] = m.usage.used
	}
	return
}

// SetMemoryAdmission is installed before guest CPUs or file handles run.
func (f *FS) SetMemoryAdmission(fn func(int64) bool) { f.admitMemory = fn }

func (n *Node) admitPages(start, end int64) bool {
	if n.fs.admitMemory == nil || n.isRootFile() || end <= start {
		return true
	}
	var needed int64
	for page := start / pageSize; page <= (end-1)/pageSize; page++ {
		if n.inode.pages[page*pageSize] == nil {
			needed++
		}
	}
	return needed == 0 || n.fs.admitMemory(needed)
}
