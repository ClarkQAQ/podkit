package linux

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

var filesystemTypes = [...]string{"rootfs", "proc", "sysfs", "tmpfs", "ramfs", "devpts"}

const freeInodes = 1 << 19

func (t *task) mountBlocks(m vfs.GuestMount) (total, free uint64) {
	if m.Type == "rootfs" && m.Size <= 0 {
		// The virtual root volume is independent of a process's page budget.
		total = 1 << 24 // 64 GiB in 4 KiB blocks
		return total, total - min(total, t.fs().RootBlocks())
	}
	if m.Size <= 0 {
		return t.MaxPages, t.MaxPages - min(t.MaxPages, t.CommittedPages())
	}
	total = (uint64(m.Size) + 4095) / 4096
	used := (uint64(t.fs().GuestUsage(m)) + 4095) / 4096
	return total, total - min(used, total)
}

func (t *task) mountTable() []vfs.GuestMount {
	return namespaceMounts(t.fs())
}

func builtinMounts() []vfs.GuestMount {
	return []vfs.GuestMount{
		{ID: 1, Source: "rootfs", Target: "/", Type: "rootfs"},
		{ID: 2, Source: "proc", Target: "/proc", Type: "proc"},
		{ID: 3, Source: "sysfs", Target: "/sys", Type: "sysfs", Flags: 1},
		{ID: 4, Source: "tmpfs", Target: "/dev/shm", Type: "tmpfs"},
		{ID: 5, Source: "devpts", Target: "/dev/pts", Type: "devpts"},
	}
}

func (t *task) statxMountID(name string, node *vfs.Node) uint64 {
	if node == nil {
		return mountFor(t.mountTable(), name).ID
	}
	id, backing := node.MountIdentity()
	if id > 1 {
		return id
	}
	// The disk root is implicit until pivot_root assigns it ID 1.
	return mountFor(builtinMounts(), backing).ID
}

func namespaceMounts(fs *vfs.FS) []vfs.GuestMount {
	table := builtinMounts()
	guests := fs.GuestMounts()
	var root, old vfs.GuestMount
	for _, m := range guests {
		if m.Target == "/" {
			root = m
		}
		if m.ID == 1 {
			old = m
		}
	}
	if root.ID != 0 {
		if root.Type == "bind" {
			root.Type = mountFor(table, root.Source).Type
		}
		if old.ID != 0 && old.ID != root.ID {
			for i := range table {
				table[i].Target = path.Join(old.Target, table[i].Target)
			}
			table = append([]vfs.GuestMount{root}, table...)
		} else if root.ID != 1 {
			table = []vfs.GuestMount{root}
		}
	}
	for _, m := range guests {
		if m.ID == 1 || m.Target == "/" {
			continue
		}
		if m.Type == "bind" {
			m.Type = mountFor(table, m.Source).Type
		}
		table = append(table, m)
	}
	return table
}

func mountFor(table []vfs.GuestMount, name string) vfs.GuestMount {
	best := table[0]
	for _, m := range table[1:] {
		if len(m.Target) >= len(best.Target) && (name == m.Target || strings.HasPrefix(name, m.Target+"/")) {
			best = m
		}
	}
	return best
}

func mountMagic(m vfs.GuestMount) uint64 {
	switch m.Type {
	case "proc":
		return 0x9fa0
	case "sysfs":
		return 0x62656572
	case "devpts":
		return 0x1cd1
	case "ramfs":
		return 0x858458f6
	}
	return 0x01021994
}

func mountOptions(m vfs.GuestMount) string {
	opts := "rw"
	if m.Flags&1 != 0 {
		opts = "ro"
	}
	for i, opt := range []string{"nosuid", "nodev", "noexec"} {
		if m.Flags&(2<<i) != 0 {
			opts += "," + opt
		}
	}
	if m.Size != 0 {
		opts += fmt.Sprintf(",size=%d", m.Size)
	}
	if m.QuotaTypes&1 != 0 {
		opts += ",usrquota"
	}
	if m.QuotaTypes&2 != 0 {
		opts += ",grpquota"
	}
	for i, kind := range []string{"usrquota", "grpquota"} {
		if m.QuotaBytes[i] != 0 {
			opts += fmt.Sprintf(",%s_block_hardlimit=%d", kind, m.QuotaBytes[i])
		}
		if m.QuotaInodes[i] != 0 {
			opts += fmt.Sprintf(",%s_inode_hardlimit=%d", kind, m.QuotaInodes[i])
		}
	}
	return opts
}

var escapeMount = strings.NewReplacer("\\", "\\134", " ", "\\040", "\t", "\\011", "\n", "\\012")

func (t *task) procMounts(info bool) []byte {
	table := t.mountTable()
	var out []byte
	for _, m := range table {
		if t.Root != "" && m.Target != t.Root && !strings.HasPrefix(m.Target, t.Root+"/") {
			continue
		}
		target := escapeMount.Replace(t.guestPath(m.Target))
		source := escapeMount.Replace(m.Source)
		opts := mountOptions(m)
		if info {
			parent := mountFor(table, path.Dir(m.Target))
			root := "/"
			if path.IsAbs(m.Source) {
				root = source
			}
			out = fmt.Appendf(out, "%d %d 0:%d %s %s %s - %s %s %s\n", m.ID, parent.ID, m.ID, root, target, opts, m.Type, source, opts)
		} else {
			out = fmt.Appendf(out, "%s %s %s %s 0 0\n", source, target, m.Type, opts)
		}
	}
	return out
}

func (t *task) queryMount(num, request, out, size, flags uint64) int64 {
	if uint32(flags)&^1 != 0 {
		return -22
	}
	if num == 458 && size > 1_000_000 {
		return -75
	}
	var req [32]byte
	if !t.Read(request, req[:4]) {
		return -14
	}
	if err := t.readStruct(request, uint64(le.Uint32(req[:])), 24, req[:]); err != 0 {
		return err
	}
	id, param := le.Uint64(req[8:]), le.Uint64(req[16:])
	fd, ns := le.Uint32(req[4:]), le.Uint64(req[24:])
	var byFD *file
	if num == 457 && flags&1 != 0 {
		if ns != 0 || id != 0 {
			return -22
		}
		byFD = t.fds[int(fd)]
		if byFD == nil {
			return -9
		}
		if byFD.node != nil {
			ns = byFD.node.MountNamespace()
			if ns == 0 {
				ns = 8
			}
		}
	} else if fd != 0 {
		if ns != 0 {
			return -22
		}
		f := t.fds[int(fd)]
		if f == nil {
			return -9
		}
		if f.ns.Type != cloneMount {
			return -22
		}
		ns = f.ns.ID
	}
	if ns == 0 {
		ns = t.namespace("mnt").ID
	}
	view := t.FS
	if ns != 8 {
		view = view.View(ns)
		if view == nil {
			return -2
		}
	}
	table := namespaceMounts(view)
	if byFD != nil {
		id = mountFor(table, byFD.name).ID
	}
	all := id == ^uint64(0) && num == 458
	if all {
		id = table[0].ID
	}
	idx := slices.IndexFunc(table, func(m vfs.GuestMount) bool { return m.ID == id })
	if idx < 0 {
		return -2
	}
	m := table[idx]
	if num == 458 {
		slices.SortFunc(table, func(a, b vfs.GuestMount) int { return cmp.Compare(a.ID, b.ID) })
		reverse := flags&1 != 0
		if reverse {
			slices.Reverse(table)
		}
		var count uint64
		for _, child := range table {
			if count == size {
				break
			}
			if param != 0 && (reverse && child.ID >= param || !reverse && child.ID <= param) {
				continue
			}
			if child.ID == id && !all || m.Target != "/" && !strings.HasPrefix(child.Target, m.Target+"/") {
				continue
			}
			if !t.Put64(out+count*8, child.ID) {
				return -14
			}
			count++
		}
		return int64(count)
	}
	const supported = 0x12ff
	buf := make([]byte, 512)
	mask := param & supported
	le.PutUint64(buf[8:], mask)
	if mask&1 != 0 {
		le.PutUint32(buf[20:], uint32(m.ID))
		le.PutUint64(buf[24:], mountMagic(m))
		le.PutUint32(buf[32:], uint32(m.Flags&1))
	}
	if mask&2 != 0 {
		parent := mountFor(table, path.Dir(m.Target))
		le.PutUint64(buf[40:], m.ID)
		le.PutUint64(buf[48:], parent.ID)
		le.PutUint32(buf[56:], uint32(m.ID))
		le.PutUint32(buf[60:], uint32(parent.ID))
		le.PutUint64(buf[64:], m.Flags)
		le.PutUint64(buf[72:], 1<<18)
	}
	if mask&64 != 0 {
		le.PutUint64(buf[112:], ns)
	}
	if mask&4096 != 0 {
		le.PutUint64(buf[144:], supported)
	}
	add := func(bit uint64, off int, s string) {
		if mask&bit != 0 {
			le.PutUint32(buf[off:], uint32(len(buf)-512))
			buf = append(buf, s...)
			buf = append(buf, 0)
		}
	}
	root := "/"
	if path.IsAbs(m.Source) {
		root = m.Source
	}
	add(8, 104, root)
	add(16, 108, t.guestPath(m.Target))
	add(32, 36, m.Type)
	add(128, 4, mountOptions(m))
	add(512, 124, m.Source)
	if size < uint64(len(buf)) {
		return -75
	}
	le.PutUint32(buf, uint32(len(buf)))
	return t.copyout(out, buf)
}
