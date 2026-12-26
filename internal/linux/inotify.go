package linux

import (
	"path"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const (
	inAccess = 1 << iota
	inModify
	inAttrib
	inCloseWrite
	inCloseRead
	inOpen
	inMovedFrom
	inMovedTo
	inCreate
	inDelete
	inDeleteSelf
	inMoveSelf
	inIgnored = 0x8000
	inDir     = 1 << 30
)

type inotifyWatch struct {
	Inode uint64
	Mask  uint32
}
type inotifyEvent struct {
	WD           int32
	Mask, Cookie uint32
	Name         string
}

func (e inotifyEvent) size() int {
	if e.Name == "" {
		return 16
	}
	return 16 + (len(e.Name)+16)&^15
}

type inotify struct {
	Fan     *fanGroup
	k       *Kernel
	Next    int32
	Watches map[int32]inotifyWatch
	Queue   []inotifyEvent
	Bytes   int
}

func (k *Kernel) registerNotify(f *file) {
	f.notify.k = k
	if k.notifiers == nil {
		k.notifiers = make(map[*file]bool)
	}
	k.notifiers[f] = true
}

func (t *task) inotifyCall(num, fd, ptr, mask uint64) int64 {
	if num == 26 {
		if fd&^(nonblock|cloexec) != 0 {
			return -22
		}
		f := &file{name: "anon_inode:inotify", flags: int(fd) & nonblock, notify: &inotify{Watches: map[int32]inotifyWatch{}}}
		id := t.addfd(f, 0, fd&cloexec != 0)
		if id >= 0 {
			t.registerNotify(f)
		}
		return id
	}
	f := t.fds[int(fd)]
	if f == nil {
		return -9
	}
	n := f.notify
	if n == nil || n.Fan != nil {
		return -22
	}
	if num == 28 {
		wd := int32(ptr)
		if _, ok := n.Watches[wd]; !ok {
			return -22
		}
		n.remove(wd)
		return 0
	}
	if mask&0xfff == 0 || mask&^0xb7000fff != 0 || mask&0x30000000 == 0x30000000 {
		return -22
	}
	node, err := t.fs().Lookup(t.atPath(atCWD, ptr, mask&0x2000000 == 0), mask&0x2000000 == 0)
	if err != nil {
		return errno(err)
	}
	if mask&0x1000000 != 0 && !node.IsDir() {
		return -20
	}
	w := inotifyWatch{node.Stat().Ino, uint32(mask)}
	for wd, prev := range n.Watches {
		if prev.Inode != w.Inode {
			continue
		}
		if mask&0x10000000 != 0 {
			return -17
		}
		if mask&0x20000000 != 0 {
			w.Mask |= prev.Mask
		}
		n.Watches[wd] = w
		return int64(wd)
	}
	n.Next++
	n.Watches[n.Next] = w
	return int64(n.Next)
}

func (n *inotify) push(e inotifyEvent) {
	if len(n.Queue) >= 16384 {
		e = inotifyEvent{WD: -1, Mask: 0x4000}
	}
	if l := len(n.Queue); l != 0 && n.Queue[l-1] == e {
		return
	}
	n.Queue = append(n.Queue, e)
	n.Bytes += e.size()
}
func (n *inotify) remove(wd int32) {
	delete(n.Watches, wd)
	n.push(inotifyEvent{WD: wd, Mask: inIgnored})
}

func (t *task) pathEvent(name string, mask, cookie uint32) {
	if len(t.notifiers) == 0 {
		return
	}
	node, _ := t.fs().Lookup(name, false)
	t.inodeEvent(node, name, mask, cookie)
}

func (t *task) inodeEvent(node *vfs.Node, name string, mask, cookie uint32) {
	name = path.Clean(name)
	dir := path.Dir(name)
	var ino, parent uint64
	var links uint32
	if node != nil {
		info := node.Stat()
		ino, links = info.Ino, info.Nlink
	}
	if name != dir {
		if d, err := t.fs().Lookup(dir, true); err == nil {
			parent = d.Stat().Ino
		}
	}
	for f := range t.notifiers {
		n := f.notify
		if n.Fan != nil {
			t.fanEvent(n, name, ino, parent, mask, links)
			continue
		}
		for wd, w := range n.Watches {
			e := inotifyEvent{WD: wd, Mask: mask, Cookie: cookie}
			switch {
			case w.Inode == ino:
				switch mask &^ inDir {
				case inDelete:
					if node.Stat().Nlink > 0 {
						e.Mask = inAttrib
					} else {
						e.Mask = inDeleteSelf
					}
				case inMovedFrom:
					e.Mask = inMoveSelf
					e.Cookie = 0
				case inCreate, inMovedTo:
					continue
				}
			case w.Inode == parent:
				e.Name = path.Base(name)
			default:
				continue
			}
			sent := w.Mask&e.Mask&0xfff != 0
			if sent {
				n.push(e)
			}
			if e.Mask == inDeleteSelf || sent && w.Mask&0x80000000 != 0 {
				n.remove(wd)
			}
		}
	}
}

func (t *task) pathResult(name string, mask uint32, err error) int64 {
	if err == nil {
		t.pathEvent(name, mask, 0)
	}
	return errno(err)
}

func (t *task) rename(old, name string, flags uint64) int64 {
	var replaced *vfs.Node
	if len(t.notifiers) != 0 && flags&vfs.RenameExchange == 0 {
		replaced, _ = t.fs().Lookup(name, false)
	}
	if err := t.creator().RenameAt2(old, name, uint32(flags)); err != nil {
		return errno(err)
	}
	if len(t.notifiers) != 0 && old != name {
		t.moveEvent(old, name, replaced)
		if flags&vfs.RenameExchange != 0 {
			t.moveEvent(name, old, nil)
		}
	}
	return 0
}

func (t *task) moveEvent(old, name string, replaced *vfs.Node) {
	var flag uint32
	node, err := t.fs().Lookup(name, false)
	if err == nil && node.IsDir() {
		flag = inDir
	}
	if node != nil {
		if replaced != nil && node.Stat().Ino == replaced.Stat().Ino {
			return
		}
		t.fanMoved(old, name, node, flag)
	}
	t.moveCookie++
	t.inodeEvent(node, old, inMovedFrom|flag, t.moveCookie)
	t.inodeEvent(node, name, inMovedTo|flag, t.moveCookie)
	if node != nil {
		t.fanMoveSelf(name, node.Stat().Ino, replaced, flag)
	}
}

func (t *task) readNotify(f *file, addr, size uint64) int64 {
	n := f.notify
	if n.Fan != nil {
		return t.readFan(f, addr, size)
	}
	if len(n.Queue) == 0 {
		if f.flags&nonblock != 0 {
			return -11
		}
		return t.block()
	}
	var count uint64
	for len(n.Queue) > 0 {
		e := n.Queue[0]
		length := e.size()
		if count+uint64(length) > size {
			if count == 0 {
				return -22
			}
			break
		}
		rec := make([]byte, length)
		le.PutUint32(rec, uint32(e.WD))
		le.PutUint32(rec[4:], e.Mask)
		le.PutUint32(rec[8:], e.Cookie)
		le.PutUint32(rec[12:], uint32(length-16))
		copy(rec[16:], e.Name)
		if !t.Write(addr+count, rec) {
			return -14
		}
		count += uint64(length)
		n.Bytes -= length
		n.Queue[0] = inotifyEvent{}
		n.Queue = n.Queue[1:]
	}
	return int64(count)
}
