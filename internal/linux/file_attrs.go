package linux

import (
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func (t *task) attributeNode(fd, ptr, flags uint64, allowPathFD bool) (*vfs.Node, int64) {
	name, f, e := t.atTarget(fd, ptr, flags)
	if e != 0 {
		return nil, e
	}
	if f != nil {
		if !allowPathFD && f.flags&0x200000 != 0 {
			return nil, -9
		}
		if f.node == nil {
			return nil, -95
		}
		return f.node, 0
	}
	n, err := t.fs().Lookup(name, flags&atNoFollow == 0)
	return n, errno(err)
}

func (t *task) nameHandle(fd, ptr, handle, id, flags uint64) int64 {
	if flags&^0x1400 != 0 {
		return -22
	}
	at := flags & 4096
	if flags&1024 == 0 {
		at |= 256
	}
	n, e := t.attributeNode(fd, ptr, at, true)
	if e != 0 {
		return e
	}
	i := n.Stat()
	if i.Ino>>63 != 0 {
		return -95
	}
	var raw [4]byte
	if !t.Read(handle, raw[:]) {
		return -14
	}
	size := le.Uint32(raw[:])
	if size > 128 {
		return -22
	}
	if !t.Put32(handle, 16) {
		return -14
	}
	if size < 16 {
		return -75
	}
	m := mountFor(t.mountTable(), n.Path())
	if !t.Put32(id, uint32(m.ID)) || !t.Put32(handle+4, 1) {
		return -14
	}
	return t.words(handle+8, i.Ino, m.ID)
}

func (t *task) openHandle(f *file, ptr, flags uint64) int64 {
	var h [24]byte
	if !t.Read(ptr, h[:8]) {
		return -14
	}
	length, kind := le.Uint32(h[:]), le.Uint32(h[4:])
	if length == 0 || length > 128 || int32(kind) < 0 {
		return -22
	}
	if f == nil || f.node == nil {
		return -9
	}
	if !t.hasCapability(capDACReadSearch) {
		return -1
	}
	if length != 16 || kind != 1 {
		return -22
	}
	if !t.Read(ptr+8, h[8:]) {
		return -14
	}
	m := mountFor(t.mountTable(), f.node.Path())
	if m.ID != le.Uint64(h[16:]) {
		return -116
	}
	name := t.fs().PathByInode(le.Uint64(h[8:]), m, t.Root)
	if name == "" || mountFor(t.mountTable(), name).ID != m.ID {
		return -116
	}
	return t.open(name, int(flags&^0xc0|0x8000), 0)
}

func (t *task) cacheStat(f *file, ptr, out, flags uint64) int64 {
	if f == nil {
		return -9
	}
	if flags != 0 {
		return -22
	}
	if f.node == nil {
		return -95
	}
	var r [16]byte
	if !t.Read(ptr, r[:]) {
		return -14
	}
	cached, dirty, err := f.node.CachePages(le.Uint64(r[:]), le.Uint64(r[8:]))
	if err != nil {
		return errno(err)
	}
	return t.words(out, cached, dirty, 0, 0, 0)
}

func (t *task) fileAttrs(set bool, fd, ptr, addr, size, flags uint64) int64 {
	flags = uint64(uint32(flags))
	if flags&^(atNoFollow|atEmptyPath) != 0 || size < 24 {
		return -22
	}
	if size > 4096 {
		return -7
	}
	var a [24]byte
	var attrs vfs.FileAttrs
	if set {
		if r := t.readStruct(addr, size, 24, a[:]); r != 0 {
			return r
		}
		// Linux rejects unknown FS_XFLAG bits before looking up the path
		// and silently clears the read-only flags.
		flagsIn := le.Uint64(a[:])
		if flagsIn&^0x800ffffb != 0 {
			return -22
		}
		attrs = vfs.FileAttrs{Flags: flagsIn &^ 0x800e0002, Project: le.Uint32(a[16:])}
	}
	n, e := t.attributeNode(fd, ptr, flags, false)
	if e != 0 {
		return e
	}
	if set {
		if attrs.Flags&^0xc0 != 0 || le.Uint32(a[8:]) != 0 || le.Uint32(a[20:]) != 0 {
			return -95
		}
		_, err := n.Attributes(&attrs)
		return t.pathResult(n.Path(), inAttrib, err)
	}
	attr, err := n.Attributes(nil)
	if err != nil {
		return errno(err)
	}
	le.PutUint64(a[:], attr.Flags)
	le.PutUint32(a[16:], attr.Project)
	if size > 24 && !t.Write(addr+24, make([]byte, size-24)) {
		return -14
	}
	return t.copyout(addr, a[:])
}

func (t *task) fileFlags(f *file, set bool, ptr uint64) int64 {
	if f.node == nil {
		return -25
	}
	a, err := f.node.Attributes(nil)
	if err != nil {
		return errno(err)
	}
	if set {
		var raw [4]byte
		if !t.Read(ptr, raw[:]) {
			return -14
		}
		flags := le.Uint32(raw[:])
		if flags&^0xc0 != 0 {
			return -95
		}
		a.Flags = uint64((flags&64)<<1 | (flags&128)>>1)
		_, err = f.node.Attributes(&a)
		return t.pathResult(f.node.Path(), inAttrib, err)
	}
	if !t.Put32(ptr, uint32((a.Flags&64)<<1|(a.Flags&128)>>1)) {
		return -14
	}
	return 0
}

func (t *task) utimensat(fd, path, ptr uint64, flags uint32) int64 {
	const (
		now  = 0x3fffffff
		omit = 0x3ffffffe
	)
	var raw [32]byte
	nsec := [2]uint64{now, now}
	if ptr != 0 {
		if !t.Read(ptr, raw[:]) {
			return -14
		}
		nsec = [2]uint64{le.Uint64(raw[8:]), le.Uint64(raw[24:])}
		// Linux skips even pathname and flag checks when both times are omitted.
		if nsec[0] == omit && nsec[1] == omit {
			return 0
		}
	}
	byFD := path == 0 && int32(fd) != -100
	if flags&^(atNoFollow|atEmptyPath) != 0 || byFD && flags != 0 {
		return -22
	}
	if byFD {
		flags = atEmptyPath
	}
	n, code := t.attributeNode(fd, path, uint64(flags), !byFD)
	if code != 0 {
		return code
	}
	stat := n.Stat()
	times := [2]int64{stat.Atime, stat.Mtime}
	stamp := time.Now().UnixNano()
	for i, ns := range nsec {
		switch ns {
		case now:
			times[i] = stamp
		case omit:
		default:
			if ns >= 1_000_000_000 {
				return -22
			}
			times[i] = int64(le.Uint64(raw[i*16:]))*1_000_000_000 + int64(ns)
		}
	}
	return t.pathResult(n.Path(), inAttrib, n.Chtimes(times[0], times[1]))
}
