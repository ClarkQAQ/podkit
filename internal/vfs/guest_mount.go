package vfs

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Temporary roots are inaccessible through a guest pathname (NUL ends it).
// Their inodes travel with machine snapshots, never with persistent disks.
const tempRoot = "/\x00tmpfs-"

type GuestMount struct {
	ID                            uint64
	Source, Target, Type, Backing string
	Flags                         uint64
	Mode, UID, GID                uint32
	Size                          int64
	Recursive                     bool
	QuotaTypes                    uint8
	QuotaBytes, QuotaInodes       [2]uint64
}

func below(name, root string) bool {
	return name == root || strings.HasPrefix(name, strings.TrimSuffix(root, "/")+"/")
}

func (f *FS) guestAt(name string) *GuestMount {
	var best *GuestMount
	for _, m := range f.guests {
		if (best == nil || len(m.Target) > len(best.Target)) && below(name, m.Target) {
			best = m
		}
	}
	return best
}

// A directory opened before an overmount still belongs to the mount
// that maps its original path to the recorded inode.
func (f *FS) directoryMount(name, backing string, fallback *GuestMount) *GuestMount {
	if name == backing {
		return nil
	}
	for _, m := range f.guests {
		if below(name, m.Target) && m.backing(name) == backing {
			return m
		}
	}
	// Older snapshots may still name the directory's previous location.
	return fallback
}

func (m *GuestMount) backing(name string) string {
	if m == nil {
		return name
	}
	if name == m.Target {
		return m.Backing
	}
	return strings.TrimSuffix(m.Backing, "/") + name[len(strings.TrimSuffix(m.Target, "/")):]
}

func (n *Node) guestPath() string {
	if n.alias != "" {
		return n.alias
	}
	return n.name
}

func (f *FS) GuestMounts() []GuestMount {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]GuestMount, len(f.guests))
	for i, m := range f.guests {
		out[i] = *m
	}
	return out
}

func (f *FS) VirtualPath(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.guests) == 0 {
		return name
	}
	clean := path.Clean(name)
	if m := f.guestAt(clean); m != nil {
		return m.backing(clean)
	}
	return name
}

func (f *FS) MountGuest(m GuestMount) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	dst, err := f.resolve(m.Target, true)
	if err != nil {
		return err
	}
	m.Target = dst.guestPath()
	if m.Target == "/" || dst.guest != nil && dst.guest.Target == m.Target {
		return syscall.EBUSY
	}
	for _, sub := range f.guests {
		if below(sub.Target, m.Target) {
			return syscall.EBUSY
		}
	}
	directory := dst.inode.Mode&TypeMask == Directory
	if m.Type != "bind" && !directory {
		return syscall.ENOTDIR
	}
	var children []GuestMount
	switch m.Type {
	case "bind":
		src, err := f.resolve(m.Source, true)
		if err != nil {
			return err
		}
		if (src.inode.Mode&TypeMask == Directory) != directory {
			return syscall.ENOTDIR
		}
		m.Source, m.Backing = src.guestPath(), src.name
		if src.guest != nil {
			m.Type, m.Size, m.QuotaTypes = src.guest.Type, src.guest.Size, src.guest.QuotaTypes
			m.QuotaBytes, m.QuotaInodes = src.guest.QuotaBytes, src.guest.QuotaInodes
		}
		if m.Recursive {
			for _, child := range f.guests {
				if child.Target != m.Source && below(child.Target, m.Source) {
					clone := *child
					clone.Target = path.Join(m.Target, strings.TrimPrefix(child.Target, m.Source))
					children = append(children, clone)
				}
			}
		}
	case "proc":
		m.Backing = "/proc"
	case "sysfs":
		m.Backing = "/sys"
	case "devpts":
		m.Backing = "/dev/pts"
	case "tmpfs", "ramfs":
		f.next++
		m.Backing = tempRoot + strconv.FormatUint(f.next, 10)
		now := time.Now().UnixNano()
		f.files[m.Backing] = &inode{quota: m.newQuota(), Info: Info{Ino: f.next, Mode: Directory | m.Mode, UID: m.UID, GID: m.GID, Nlink: 2, Atime: now, Mtime: now, Ctime: now}}
	default:
		return syscall.ENODEV
	}
	f.addGuest(m)
	for _, child := range children {
		f.addGuest(child)
	}
	return nil
}

func (f *FS) addGuest(m GuestMount) {
	f.mountID = max(5, f.mountID) + 1
	m.ID = f.mountID
	f.guests = append(f.guests, &m)
}

func (m *GuestMount) tempBase() string {
	if !strings.HasPrefix(m.Backing, tempRoot) {
		return ""
	}
	root, _, _ := strings.Cut(m.Backing[1:], "/")
	return m.Backing[:len(root)+1]
}

func (f *FS) tempUsage(base string) int64 {
	var used int64
	seen := make(map[*inode]bool)
	for p, node := range f.files {
		if below(p, base) && !seen[node] {
			used += node.Size
			seen[node] = true
		}
	}
	return used
}

func (n *Node) QuotaTypes() uint8 {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.quotas() == nil {
		return 0
	}
	return n.guest.QuotaTypes
}

// RootBlocks reports 4 KiB blocks. With no limit the default virtual disk
// also counts the read-only image. A limit covers only writable pages.
func (f *FS) RootBlocks() (total, free uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q := f.rootQuota; q != nil {
		return q.limit / pageSize, q.remaining() / pageSize
	}
	total = 1 << 24 // 64 GiB
	var blocks uint64
	seen := make(map[*inode]bool)
	for name, n := range f.files {
		if n.Mode&TypeMask != Regular || strings.HasPrefix(name, tempRoot) || strings.HasPrefix(name, "/dev/shm/") {
			continue
		}
		if n.Nlink > 1 {
			if seen[n] {
				continue
			}
			seen[n] = true
		}
		allocated, _ := n.cachePages(0, 0, false)
		blocks += allocated
	}
	return total, total - min(total, blocks)
}

func (f *FS) GuestUsage(m GuestMount) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if m.tempBase() == "" {
		return 0
	}
	return f.tempUsage(m.tempBase())
}

func (f *FS) RemountGuest(m GuestMount) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	root := f.guestAt(m.Target)
	if root == nil || root.ID != m.ID {
		return syscall.EINVAL
	}
	if root.Size != m.Size {
		base := root.tempBase()
		if base == "" || m.Size != 0 && m.Size < f.tempUsage(base) {
			return syscall.EINVAL
		}
		for _, view := range f.views {
			for _, alias := range view.guests {
				if alias.tempBase() == base {
					alias.Size = m.Size
				}
			}
		}
	}
	root.Flags = m.Flags
	return nil
}

func (f *FS) UpdateGuest(target string, set, clear uint64, recursive bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	root := f.guestAt(target)
	if root == nil || root.Target != target {
		return syscall.EINVAL
	}
	for _, m := range f.guests {
		if m == root || recursive && below(m.Target, target) {
			m.Flags = m.Flags&^clear | set
		}
	}
	return nil
}

func (f *FS) MoveGuest(from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.guestAt(from)
	if m == nil || from != m.Target || below(to, from) {
		return syscall.EINVAL
	}
	src, err := f.resolve(from, true)
	if err != nil {
		return err
	}
	dst, err := f.resolve(to, true)
	if err != nil {
		return err
	}
	if (src.inode.Mode&TypeMask == Directory) != (dst.inode.Mode&TypeMask == Directory) {
		return syscall.ENOTDIR
	}
	to = dst.guestPath()
	if to == "/" || dst.guest != nil && dst.guest.Target == to {
		return syscall.EBUSY
	}
	for _, other := range f.guests {
		if below(other.Target, from) {
			other.Target = to + other.Target[len(from):]
		}
	}
	for n := range f.opened {
		if n.fs == f && below(n.alias, from) && f.detached[n.guest] == nil {
			n.alias = to + n.alias[len(from):]
		}
	}
	return nil
}

func (f *FS) UnmountGuest(name string, detach bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name == "/" {
		return syscall.EBUSY
	}
	root := f.guestAt(name)
	if root == nil || name != root.Target {
		return syscall.EINVAL
	}
	if !detach {
		for _, m := range f.guests {
			if m != root && below(m.Target, name) {
				return syscall.EBUSY
			}
		}
		for n := range f.opened {
			if n.guest == root {
				return syscall.EBUSY
			}
		}
	}
	f.guests = slices.DeleteFunc(f.guests, func(m *GuestMount) bool { return below(m.Target, name) })
	f.discardTempRoots()
	return nil
}

func (f *FS) discardTempRoots() {
	retained := map[string]bool{}
	live := map[*GuestMount]bool{}
	for _, v := range f.views {
		for _, m := range v.guests {
			if root := m.tempBase(); root != "" {
				retained[root] = true
			}
		}
	}
	// Detached mounts stay accessible through their open handles. Keep
	// their trees and mount identities out of pathname lookup on restore.
	for n := range f.opened {
		m := n.guest
		if m == nil {
			continue
		}
		root := m.tempBase()
		if root == "" {
			continue
		}
		retained[root] = true
		if !slices.Contains(n.fs.guests, m) {
			live[m] = true
			if n.fs.detached == nil {
				n.fs.detached = make(detachedMounts)
			}
			if n.fs.detached[m] == nil {
				n.fs.detached[m] = make(map[uint64]string)
			}
		}
	}
	for _, v := range f.views {
		for m := range v.detached {
			if !live[m] {
				delete(v.detached, m)
			}
		}
	}
	for p := range f.files {
		if strings.HasPrefix(p, tempRoot) {
			root, _, _ := strings.Cut(p[1:], "/")
			if !retained["/"+root] {
				delete(f.files, p)
			}
		}
	}
}

// PivotGuest changes only the paths exposed by guest mounts. The disk root
// and the host mount table keep their native backing names.
func (f *FS) PivotGuest(newRoot, putOld string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	newMount := f.guestAt(newRoot)
	if newMount == nil || newMount.Target != newRoot || newRoot == "/" || !below(putOld, newRoot) || newRoot == putOld {
		return syscall.EINVAL
	}
	if f.guestAt(putOld) != newMount || f.mountAt(newMount.Backing) != nil {
		return syscall.EBUSY
	}
	for _, name := range []string{newRoot, putOld} {
		n, err := f.resolve(name, true)
		if err != nil {
			return err
		}
		if n.inode.Mode&TypeMask != Directory {
			return syscall.ENOTDIR
		}
		if n.host != nil {
			return syscall.EXDEV
		}
	}
	if f.guestAt("/") == nil {
		f.guests = append(f.guests, &GuestMount{ID: 1, Source: "rootfs", Type: "rootfs", Target: "/", Backing: "/"})
	}
	relocate := func(name string) string {
		if below(name, newRoot) {
			return path.Join("/", strings.TrimPrefix(name, newRoot))
		}
		return path.Join(strings.TrimPrefix(putOld, newRoot), name)
	}
	for _, m := range f.guests {
		m.Target = relocate(m.Target)
	}
	for n := range f.opened {
		if n.fs != f || f.detached[n.guest] != nil {
			continue
		}
		n.alias = relocate(n.guestPath())
		n.guest = f.guestAt(n.alias)
	}
	return nil
}

func (n *Node) available(end int64) bool {
	m := n.guest
	if m == nil || m.Size == 0 || end <= n.inode.Size {
		return true
	}
	return end-n.inode.Size <= m.Size-n.fs.tempUsage(m.tempBase())
}

// DisconnectedMountParent retains the mount ancestry of an open directory
// that was moved outside a bind mount through another view of the filesystem.
func (n *Node) DisconnectedMountParent() string {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if n.guest != nil && !below(n.name, n.guest.Backing) {
		return path.Dir(n.guest.Target)
	}
	return ""
}
