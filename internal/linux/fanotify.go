package linux

import (
	"bytes"
	"path"
	"slices"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const (
	fanFID       = 0x200
	fanDirFID    = 0x400
	fanName      = 0x800
	fanTargetFID = 0x1000
	fanFIDFlags  = fanFID | fanDirFID | fanName | fanTargetFID
	fanReportMnt = 0x4000
	fanAdmin     = 0xc | 0x30 | 0x80 | 0x100 | 0x2000

	fanAdd      = 1
	fanRemove   = 2
	fanIgnored  = 0x20
	fanSurvive  = 0x40
	fanFlush    = 0x80
	fanEvict    = 0x200
	fanIgnore   = 0x400
	fanMarkType = 0x110

	fanOpenExec = 1 << 12
	fanOverflow = 1 << 14
	fanChild    = 1 << 27
	fanRename   = 1 << 28
	fanEvents   = inAccess | inModify | inOpen | inCloseRead | inCloseWrite | fanOpenExec
	fanDirents  = inCreate | inDelete | inMovedFrom | inMovedTo | fanRename
	fanInodes   = inAttrib | inDeleteSelf | inMoveSelf | fanDirents
	fanRecord   = 24
)

type fanGroup struct {
	Flags, OpenFlags int
	Inodes, Mounts   map[uint64]fanWatch
	Queue            []fanEvent
}

type fanWatch struct {
	Mask, Ignore, Flags uint32
}

type fanEvent struct {
	Mask, PID uint32
	Inode     uint64
	Name      string
	Info      []byte
	node      *vfs.Node
}

func (f *file) closeNotify() {
	n := f.notify
	delete(n.k.notifiers, f)
	if n.Fan != nil {
		for _, e := range n.Fan.Queue {
			if e.node != nil {
				e.node.Close()
			}
		}
	}
}

func (t *task) fanInit(flags, oflags uint64) int64 {
	flags, oflags = uint64(uint32(flags)), uint64(uint32(oflags))
	if (flags&fanAdmin != 0 || flags&(fanFIDFlags|fanReportMnt) == 0) && !t.hasCapability(capSysAdmin) {
		return -1
	}
	if flags & ^uint64(fanFIDFlags|fanReportMnt|fanAdmin|0x43) != 0 ||
		flags&fanReportMnt != 0 && flags&fanFIDFlags != 0 ||
		flags&fanName != 0 && flags&fanDirFID == 0 ||
		flags&fanTargetFID != 0 && flags&(fanName|fanFID) != fanName|fanFID {
		return -22
	}
	if oflags&3 == 3 || oflags & ^uint64(3|0x400|nonblock|0x1000|0x20000|0x40000|cloexec|0x100000) != 0 {
		return -22
	}
	if flags&0x40 != 0 { // FAN_ENABLE_AUDIT requires CAP_AUDIT_WRITE.
		return -1
	}
	return t.newFanGroup(int(flags), int(oflags))
}

func (t *task) newFanGroup(flags, oflags int) int64 {
	g := &fanGroup{Flags: flags, OpenFlags: oflags, Inodes: map[uint64]fanWatch{}, Mounts: map[uint64]fanWatch{}}
	f := &file{name: "anon_inode:[fanotify]", flags: 2, notify: &inotify{Fan: g}}
	if flags&2 != 0 {
		f.flags |= nonblock
	}
	fd := t.addfd(f, 0, flags&1 != 0)
	if fd >= 0 {
		t.registerNotify(f)
	}
	return fd
}

func (t *task) fanMark(f *file, flags, mask, dirfd, ptr uint64) int64 {
	flags = uint64(uint32(flags))
	cmd, kind := flags&(fanAdd|fanRemove|fanFlush), flags&fanMarkType
	const mountEvents = 0x3000000
	const validEvents = fanEvents | fanInodes | fanChild | inDir | mountEvents | 0x178000
	if flags & ^uint64(0x7ff) != 0 || mask & ^uint64(validEvents) != 0 || flags&(fanIgnore|fanIgnored) == fanIgnore|fanIgnored {
		return -22
	}
	switch cmd {
	case fanAdd, fanRemove:
		if mask == 0 {
			return -22
		}
	case fanFlush:
		if flags != kind|fanFlush {
			return -22
		}
	default:
		return -22
	}
	if f == nil {
		return -9
	}
	if f.notify == nil || f.notify.Fan == nil {
		return -22
	}
	g := f.notify.Fan
	if g.Flags&fanReportMnt != 0 {
		if kind != fanMarkType || mask & ^uint64(mountEvents) != 0 {
			return -22
		}
	} else if kind == fanMarkType || mask&mountEvents != 0 {
		return -22
	}
	if kind != 0 && !t.hasCapability(capSysAdmin) {
		return -1
	}
	// Notification groups cannot intercept access or receive filesystem errors.
	if mask&0x178000 != 0 || mask&fanInodes != 0 && g.Flags&fanFIDFlags == 0 || mask&fanRename != 0 && g.Flags&fanName == 0 {
		return -22
	}
	marks := g.Inodes
	if kind == 16 {
		marks = g.Mounts
	}
	if cmd == fanFlush {
		clear(marks)
		return 0
	}
	var node *vfs.Node
	if ptr == 0 {
		d := t.fds[int(int32(dirfd))]
		if d == nil {
			return -9
		}
		if d.node == nil {
			return -95
		}
		node = d.node
	} else {
		follow := flags&4 == 0
		name, code := t.resolvePath(dirfd, ptr, follow)
		if code != 0 {
			return code
		}
		var err error
		node, err = t.fs().Lookup(name, follow)
		if err != nil {
			return errno(err)
		}
	}
	info := node.Stat()
	strict := g.Flags&fanTargetFID != 0 || mask&fanRename != 0 || flags&fanIgnore != 0
	if !node.IsDir() && (flags&8 != 0 || cmd == fanAdd && strict && mask&(fanDirents|fanChild|inDir) != 0) {
		return -20
	}
	if !t.fanReadable(info) {
		return -13
	}
	id := info.Ino
	if id>>63 != 0 && g.Flags&fanFIDFlags != 0 {
		return -95
	}
	if kind == 16 {
		id = mountFor(t.mountTable(), node.Path()).ID
	}
	ignore := flags & (fanIgnore | fanIgnored)
	if flags&fanIgnored != 0 {
		mask &^= fanChild | inDir
	}
	if !node.IsDir() {
		mask &^= fanChild
	}
	w, exists := marks[id]
	if cmd == fanRemove {
		if !exists {
			return -2
		}
		if ignore != 0 {
			w.Ignore &^= uint32(mask)
		} else {
			w.Mask &^= uint32(mask)
		}
		if w.Mask|w.Ignore == 0 {
			delete(marks, id)
			return 0
		}
	} else {
		if ignore != 0 && flags&fanSurvive == 0 {
			if ignore == fanIgnore && node.IsDir() {
				return -21
			}
			if t.fanHasOpen(id, true) {
				return 0
			}
		}
		if exists && flags&fanEvict != 0 && w.Flags&fanEvict == 0 ||
			ignore == fanIgnored && w.Flags&fanIgnore != 0 ||
			ignore == fanIgnore && flags&fanSurvive == 0 && w.Flags&fanSurvive != 0 {
			return -17
		}
		w.Flags = w.Flags&^fanEvict | uint32(flags&fanEvict)
		if ignore != 0 {
			w.Ignore |= uint32(mask)
			w.Flags |= uint32(flags & (fanIgnore | fanSurvive))
		} else {
			w.Mask |= uint32(mask)
		}
	}
	marks[id] = w
	return 0
}

func (t *task) fanReadable(i vfs.Info) bool {
	uid, gid := t.UID, t.GID
	if t.FSUID != nil {
		uid = *t.FSUID
	}
	if t.FSGID != nil {
		gid = *t.FSGID
	}
	if uid == i.UID {
		return i.Mode&0400 != 0
	}
	if gid == i.GID || slices.Contains(t.Groups, i.GID) {
		return i.Mode&0040 != 0
	}
	return i.Mode&0004 != 0
}

func (t *task) fanHasOpen(id uint64, write bool) bool {
	for _, task := range t.tasks {
		for _, f := range task.fds {
			if f.node != nil && (!write || f.flags&3 != 0) && f.node.Stat().Ino == id {
				return true
			}
		}
	}
	return false
}

func (g *fanGroup) match(id uint64, mask, required uint32) (uint32, uint32) {
	w := g.Inodes[id]
	if mask&inModify != 0 && w.Ignore != 0 && w.Flags&fanSurvive == 0 {
		w.Ignore = 0
		g.Inodes[id] = w
	}
	if w.Mask&required != required {
		w.Mask = 0
	}
	if w.Flags&fanIgnore != 0 && w.Ignore&required != required {
		w.Ignore = 0
	}
	return w.Mask, w.Ignore &^ (fanChild | inDir)
}

// A dirent event identifies the changed directory. Link-count and self
// events identify the inode itself and have no parent/name context.
func (t *task) fanEvent(n *inotify, name string, id, parent uint64, mask, links uint32) {
	g := n.Fan
	if len(g.Inodes)+len(g.Mounts) == 0 || id == 0 || id>>63 != 0 {
		return
	}
	if mask == inDelete || mask == inCreate && links > 1 {
		t.fanNotify(n, name, id, 0, inAttrib)
	}
	if mask == inDelete|inDir {
		t.fanDelete(n, name, id, inDir)
	}
	t.fanNotify(n, name, id, parent, mask)
	if links == 0 && mask&inDir == 0 && mask&(inDelete|inCloseRead|inCloseWrite) != 0 {
		t.fanDelete(n, name, id, 0)
	}
}

func (t *task) fanDelete(n *inotify, name string, id uint64, dir uint32) {
	if _, exists := n.Fan.Inodes[id]; exists && (dir != 0 || !t.fanHasOpen(id, false)) {
		t.fanNotify(n, name, id, 0, inDeleteSelf|dir)
		delete(n.Fan.Inodes, id)
	}
}

func (t *task) fanMoveSelf(name string, id uint64, replaced *vfs.Node, dir uint32) {
	for f := range t.notifiers {
		n := f.notify
		if n.Fan == nil {
			continue
		}
		if replaced != nil {
			info := replaced.Stat()
			t.fanNotify(n, name, info.Ino, 0, inAttrib|dir)
			if info.Nlink == 0 {
				t.fanDelete(n, name, info.Ino, dir)
			}
		}
		t.fanNotify(n, name, id, 0, inMoveSelf|dir)
	}
}

func (t *task) writeFan(addr, size uint64) int64 {
	if size < 8 {
		return -22
	}
	var response [8]byte
	if !t.Read(addr, response[:]) {
		return -14
	}
	action := le.Uint32(response[4:])
	if int32(le.Uint32(response[:])) < 0 || action != 1 && action != 2 {
		return -22
	}
	return -2 // Notification-only groups have no pending permission requests.
}

func (t *task) fanExecutable(name string) ([]byte, uint64, error) {
	data, key, err := t.fs().Executable(name)
	if err != nil {
		return nil, 0, err
	}
	node, err := t.fs().Lookup(name, true)
	if err == nil && node.Stat().Ino>>63 == 0 {
		name = node.Path()
		var parent uint64
		if dir, err := t.fs().Lookup(path.Dir(name), true); err == nil {
			parent = dir.Stat().Ino
		}
		for f := range t.notifiers {
			if f.notify.Fan != nil {
				t.fanNotify(f.notify, name, node.Stat().Ino, parent, inOpen|fanOpenExec)
			}
		}
	}
	return data, key, nil
}

func (t *task) fanNotify(n *inotify, name string, id, parent uint64, mask uint32) {
	g := n.Fan
	ondir := mask & inDir
	dirent := mask&fanDirents != 0
	watched := id
	if dirent {
		watched = parent
	}
	m, ignore := g.match(watched, mask, ondir)
	if !dirent && parent != 0 {
		pm, pi := g.match(parent, mask, ondir|fanChild)
		m |= pm
		ignore |= pi
	}
	if len(g.Mounts) != 0 {
		m |= g.Mounts[mountFor(t.mountTable(), name).ID].Mask
	}
	mask &= m &^ ignore
	if mask & ^uint32(inDir) == 0 {
		return
	}
	if g.Flags&fanFIDFlags == 0 {
		t.queueFan(n, fanEvent{Mask: mask & fanEvents, Name: name, Inode: id})
		return
	}
	mount := mountFor(t.mountTable(), name).ID
	e := fanEvent{Mask: mask}
	switch {
	case g.Flags&fanDirFID == 0:
		e.Info = fanInfo(nil, 1, watched, mount, "")
	case ondir != 0 && !dirent:
		e.Info = g.dirInfo(id, mount, ".")
	case parent != 0:
		e.Info = g.dirInfo(parent, mount, path.Base(name))
		if !dirent && g.Flags&fanFID != 0 || dirent && g.Flags&fanTargetFID != 0 {
			e.Info = fanInfo(e.Info, 1, id, mount, "")
		}
	case g.Flags&fanFID != 0:
		e.Info = fanInfo(nil, 1, id, mount, "")
	default:
		return
	}
	t.queueFan(n, e)
}

func (g *fanGroup) dirInfo(id, mount uint64, name string) []byte {
	if g.Flags&fanName == 0 {
		return fanInfo(nil, 3, id, mount, "")
	}
	return fanInfo(nil, 2, id, mount, name)
}

// Use the same fsid as statfs and the same opaque handle as name_to_handle_at.
func fanInfo(dst []byte, kind byte, id, mount uint64, name string) []byte {
	size := 36
	if name != "" {
		size += (len(name) + 4) &^ 3
	}
	start := len(dst)
	dst = append(dst, make([]byte, size)...)
	b := dst[start:]
	b[0] = kind
	le.PutUint16(b[2:], uint16(size))
	le.PutUint64(b[4:], 1)
	le.PutUint32(b[12:], 16)
	le.PutUint32(b[16:], 1)
	le.PutUint64(b[20:], id)
	le.PutUint64(b[28:], mount)
	copy(b[36:], name)
	return dst
}

func (t *task) fanMoved(old, name string, node *vfs.Node, dir uint32) {
	for f := range t.notifiers {
		n := f.notify
		if n.Fan == nil || n.Fan.Flags&fanName == 0 {
			continue
		}
		e := fanEvent{Mask: fanRename | dir}
		mount := mountFor(t.mountTable(), name).ID
		for i, entry := range [2]string{old, name} {
			parent, err := t.fs().Lookup(path.Dir(entry), true)
			if err != nil {
				continue
			}
			id := parent.Stat().Ino
			mask, ignore := n.Fan.match(id, fanRename, dir)
			if mask&^ignore&fanRename != 0 {
				e.Info = fanInfo(e.Info, byte(10+2*i), id, mount, path.Base(entry))
			}
		}
		if len(e.Info) == 0 {
			continue
		}
		if n.Fan.Flags&fanTargetFID != 0 {
			e.Info = fanInfo(e.Info, 1, node.Stat().Ino, mount, "")
		}
		t.queueFan(n, e)
	}
}

func (t *task) queueFan(n *inotify, e fanEvent) {
	g := n.Fan
	e.PID = uint32(t.tgid())
	if g.Flags&0x100 != 0 {
		e.PID = uint32(t.ID)
	}
	for i := len(g.Queue) - 1; i >= 0; i-- {
		prev := &g.Queue[i]
		if prev.Inode == e.Inode && prev.PID == e.PID && (prev.Mask^e.Mask)&(inDir|fanRename) == 0 && bytes.Equal(prev.Info, e.Info) {
			prev.Mask |= e.Mask
			return
		}
	}
	if g.Flags&16 == 0 && len(g.Queue) >= 16384 {
		if len(g.Queue) > 16384 {
			return
		}
		e = fanEvent{Mask: fanOverflow}
	} else if e.Inode != 0 {
		// Only classic fd groups pin the inode until read.
		var err error
		e.node, err = t.fs().Open(e.Name, g.OpenFlags, 0)
		if err != nil {
			return
		}
	}
	g.Queue = append(g.Queue, e)
	n.Bytes += fanRecord + len(e.Info)
}

func (t *task) readFan(f *file, addr, size uint64) int64 {
	n, g := f.notify, f.notify.Fan
	if n.Bytes == 0 {
		if f.flags&nonblock != 0 {
			return -11
		}
		return t.block()
	}
	var count uint64
	for len(g.Queue) > 0 {
		e := &g.Queue[0]
		length := uint64(fanRecord + len(e.Info))
		if size-count < length {
			if count == 0 {
				return -22
			}
			break
		}
		if !t.writable(addr+count, length) {
			if e.node != nil {
				e.node.Close()
			}
			*e = fanEvent{}
			g.Queue = g.Queue[1:]
			n.Bytes -= int(length)
			return -14
		}
		fd := int64(-1)
		if e.Inode != 0 {
			if e.node == nil {
				var err error
				e.node, err = t.fs().Reopen(e.Name, e.Inode, g.OpenFlags)
				if err != nil {
					if count != 0 {
						break
					}
					return errno(err)
				}
			}
			denied, err := t.landlockOpen(e.node.Path(), g.OpenFlags)
			if err != 0 {
				e.node.Close()
			} else {
				fd = t.addfd(&file{name: e.Name, node: e.node, flags: g.OpenFlags &^ cloexec, denied: denied, noNotify: true}, 0, g.OpenFlags&cloexec != 0)
				if fd < 0 {
					if count != 0 {
						break
					}
					return fd
				}
			}
		}
		pid := e.PID
		if g.Flags&fanFIDFlags != 0 && pid != uint32(t.tgid()) {
			pid = 0
		}
		t.words(addr+count, length|3<<32|fanRecord<<48, uint64(e.Mask), uint64(pid)<<32|uint64(uint32(fd)))
		if len(e.Info) != 0 {
			// A single directory handle without a name is tagged FID for a
			// non-directory event unless it merged with a dirent event.
			if g.Flags&fanFIDFlags == fanDirFID && e.Mask&(fanDirents|inDir) == 0 {
				e.Info[0] = 1
			}
			t.Write(addr+count+fanRecord, e.Info)
		}
		*e = fanEvent{}
		g.Queue = g.Queue[1:]
		n.Bytes -= int(length)
		count += length
	}
	return int64(count)
}
