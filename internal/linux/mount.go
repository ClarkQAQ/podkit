package linux

import (
	"math"
	"path"
	"strconv"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type mountContext struct {
	Mount       vfs.GuestMount
	Tree, Ready bool
}

func (t *task) mountPath(fd, ptr uint64, empty bool) (string, int64) {
	s, ok := t.String(ptr)
	if !ok {
		return "", -14
	}
	if s == "" && empty {
		if int32(fd) == -100 {
			return path.Join("/", t.Root, t.Dir), 0
		}
		f := t.fds[int(fd)]
		if f == nil {
			return "", -9
		}
		if f.mount != nil && f.mount.Tree {
			return f.mount.Mount.Target, 0
		}
		if f.node != nil {
			return f.node.Path(), 0
		}
		return "", -22
	}
	name, err := t.resolveName(fd, s, true, 0)
	if err != 0 {
		return "", err
	}
	n, e := t.fs().Lookup(name, true)
	if e != nil {
		return "", errno(e)
	}
	return n.Path(), 0
}

func (t *task) newMount(typ string) (vfs.GuestMount, int64) {
	m := vfs.GuestMount{Type: typ, Source: typ, Mode: 01777, UID: t.UID, GID: t.GID}
	switch typ {
	case "tmpfs", "ramfs", "proc", "devpts", "bind":
	case "sysfs":
		m.Flags = 1
	default:
		return m, -19
	}
	return m, 0
}

func (t *task) mountOption(m *vfs.GuestMount, key, value string) int64 {
	if m.ID != 0 && key != "ro" && key != "rw" && key != "size" {
		return -95
	}
	switch key {
	case "source":
		m.Source = value
		return 0
	case "ro":
		m.Flags |= 1
		return 0
	case "rw":
		m.Flags &^= 1
		return 0
	}
	if m.Type != "tmpfs" && m.Type != "ramfs" {
		return -95
	}
	base := 10
	mult := uint64(1)
	switch key {
	case "mode":
		base = 8
	case "uid", "gid":
	case "size":
		if value == "" {
			return -22
		}
		switch value[len(value)-1] {
		case 'k', 'K':
			mult = 1 << 10
		case 'm', 'M':
			mult = 1 << 20
		case 'g', 'G':
			mult = 1 << 30
		case '%':
			mult = t.MaxPages * 4096 / 100
		}
		if mult != 1 {
			value = value[:len(value)-1]
		}
	default:
		return -95
	}
	v, err := strconv.ParseUint(value, base, 32)
	if err != nil {
		return -22
	}
	switch key {
	case "mode":
		m.Mode = uint32(v) & 07777
	case "uid":
		m.UID = uint32(v)
	case "gid":
		m.GID = uint32(v)
	case "size":
		if mult == 0 || v > math.MaxInt64/mult {
			return -22
		}
		m.Size = int64(v * mult)
	}
	return 0
}

func (t *task) mountOptions(m *vfs.GuestMount, ptr uint64) int64 {
	if ptr == 0 {
		return 0
	}
	opts, ok := t.String(ptr)
	if !ok {
		return -14
	}
	for opt := range strings.SplitSeq(opts, ",") {
		if opt == "" {
			continue
		}
		key, value, _ := strings.Cut(opt, "=")
		if err := t.mountOption(m, key, value); err != 0 {
			return err
		}
	}
	return 0
}

func (t *task) mountLegacy(srcPtr, dstPtr, kindPtr, flags, data uint64) int64 {
	dst, err := t.mountPath(atCWD, dstPtr, false)
	if err != 0 {
		return err
	}
	if flags&0xffff0000 == 0xc0ed0000 {
		flags &= 0xffff
	}
	if flags&0x1e0000 != 0 {
		if mountFor(t.mountTable(), dst).Target != dst {
			return -22
		}
		// Mount namespaces copy their mount table and have no propagation peers.
		if flags&^uint64(0x4000) == 0x40000 {
			return 0
		}
		return -95
	}
	if flags&^(15|32|4096|8192|16384|32768) != 0 {
		return -95
	}
	if flags&8192 != 0 && flags != 8192 || flags&16384 != 0 && flags&4096 == 0 {
		return -22
	}
	if flags&32 != 0 {
		m := mountFor(t.mountTable(), dst)
		if m.Target != dst {
			return -22
		}
		m.Flags = flags & 15
		if err = t.mountOptions(&m, data); err != 0 {
			return err
		}
		return errno(t.fs().RemountGuest(m))
	}
	kind := "bind"
	if flags&(4096|8192) == 0 {
		var ok bool
		kind, ok = t.String(kindPtr)
		if !ok {
			return -14
		}
	}
	m, err := t.newMount(kind)
	if err != 0 {
		return err
	}
	m.Target = dst
	m.Flags |= flags & 15
	if kind == "bind" {
		m.Source, err = t.mountPath(atCWD, srcPtr, false)
		if err != 0 {
			return err
		}
		if flags&8192 != 0 {
			return t.moveMount(m.Source, dst)
		}
		m.Flags |= mountFor(t.mountTable(), m.Source).Flags
		m.Recursive = flags&16384 != 0
	} else {
		if srcPtr != 0 {
			src, ok := t.String(srcPtr)
			if !ok {
				return -14
			}
			if src != "" {
				m.Source = src
			}
		}
		if err = t.mountOptions(&m, data); err != 0 {
			return err
		}
	}
	return errno(t.fs().MountGuest(m))
}

func (t *task) configMount(f *file, cmd, key, value uint64) int64 {
	if f == nil {
		return -9
	}
	ctx := f.mount
	if ctx == nil || ctx.Tree || ctx.Ready {
		return -22
	}
	switch cmd {
	case 0, 1:
		k, ok := t.String(key)
		if !ok {
			return -14
		}
		var v string
		if cmd == 1 {
			v, ok = t.String(value)
			if !ok {
				return -14
			}
		}
		return t.mountOption(&ctx.Mount, k, v)
	case 6, 8:
		if ctx.Mount.Target != "" {
			return -22
		}
		ctx.Ready = true
		return 0
	case 7:
		if ctx.Mount.Target == "" {
			return -22
		}
		return errno(t.fs().RemountGuest(ctx.Mount))
	}
	return -95
}

func (t *task) mountAttr(ptr, size uint64) (uint64, uint64, int64) {
	var attr [32]byte
	if err := t.readStruct(ptr, size, 32, attr[:]); err != 0 {
		return 0, 0, err
	}
	set, clear := le.Uint64(attr[:]), le.Uint64(attr[8:])
	if propagation := le.Uint64(attr[16:]); (set|clear)&^15 != 0 || propagation != 0 && propagation != 1<<18 {
		return 0, 0, -95
	}
	return set, clear, 0
}

func (t *task) pivotRoot(newPtr, oldPtr uint64) int64 {
	if t.Root != "" {
		return -22
	}
	root, err := t.mountPath(atCWD, newPtr, false)
	if err != 0 {
		return err
	}
	old, err := t.mountPath(atCWD, oldPtr, false)
	if err != 0 {
		return err
	}
	if ex := t.fs().PivotGuest(root, old); ex != nil {
		return errno(ex)
	}
	old = strings.TrimPrefix(old, root)
	t.relocateMounts(func(name string) string {
		if name == root || strings.HasPrefix(name, root+"/") {
			return path.Join("/", strings.TrimPrefix(name, root))
		}
		return path.Join(old, name)
	})
	return 0
}

func (t *task) moveMount(from, to string) int64 {
	if ex := t.fs().MoveGuest(from, to); ex != nil {
		return errno(ex)
	}
	t.relocateMounts(func(name string) string {
		if name == from || strings.HasPrefix(name, from+"/") {
			return to + name[len(from):]
		}
		return name
	})
	return 0
}

func (t *task) relocateMounts(relocate func(string) string) {
	seen := make(map[*mountContext]bool)
	for _, p := range t.tasks {
		if p.MntNS != t.MntNS || p.Exited {
			continue
		}
		dir := path.Join("/", p.Root, p.Dir)
		if p.Root != "" {
			p.Root = strings.TrimSuffix(relocate(p.Root), "/")
		}
		if dir != "/" {
			p.Dir = p.guestPath(relocate(dir))
		}
		for _, f := range p.fds {
			if f.node != nil && f.node.MountNamespace() == t.MntNS {
				f.name = f.node.Path()
			}
			if ctx := f.mount; ctx != nil && !seen[ctx] {
				seen[ctx] = true
				if ctx.Mount.Target != "" {
					ctx.Mount.Target = relocate(ctx.Mount.Target)
				}
				if ctx.Mount.Type == "bind" {
					ctx.Mount.Source = relocate(ctx.Mount.Source)
				}
			}
		}
	}
}

// Guest filesystems have no active user, group or project quota accounting.
func (t *task) quota(num, a, b uint64) int64 {
	cmd := uint32(a)
	if num == 443 {
		if t.fds[int(a)] == nil {
			return -9
		}
		cmd = uint32(b)
	}
	if cmd&255 >= 3 {
		return -22
	}
	op := cmd >> 8
	if num == 60 {
		if b == 0 && op == 0x800001 {
			return 0
		}
		name, err := t.mountPath(atCWD, b, false)
		if err != 0 {
			return err
		}
		if !strings.HasPrefix(name, "/dev/vd") || len(name) != 8 {
			return -15
		}
	}
	switch op {
	case 0x800001:
		return 0
	case 0x800003, 0x800004, 0x800005, 0x800007, 0x800009:
		return -3
	case 0x800002, 0x800006, 0x800008:
		return -95
	}
	return -22
}

func (t *task) mountCall(num uint64, args [6]uint64) int64 {
	a, b, c, d, e := args[0], args[1], args[2], args[3], args[4]
	f := t.fds[int(a)]
	switch num {
	case 39:
		if b&^11 != 0 {
			return -22
		}
		name, err := t.mountPath(atCWD, a, false)
		if err != 0 {
			return err
		}
		if b&2 == 0 {
			for _, p := range t.tasks {
				cwd := path.Join("/", p.Root, p.Dir)
				if !p.Exited && p.MntNS == t.MntNS && (cwd == name || strings.HasPrefix(cwd, name+"/")) {
					return -16
				}
			}
		}
		return errno(t.fs().UnmountGuest(name, b&2 != 0))
	case 40:
		return t.mountLegacy(a, b, c, d, e)
	case 41:
		return t.pivotRoot(a, b)
	case 60, 443:
		return t.quota(num, a, b)
	case 428, 467:
		if c&^(cloexec|1|0x100|0x800|0x1000|0x8000) != 0 || c&0x8000 != 0 && c&1 == 0 {
			return -22
		}
		name, err := t.mountPath(a, b, c&0x1000 != 0)
		if err != 0 {
			return err
		}
		m := vfs.GuestMount{Source: name, Type: "bind", Flags: mountFor(t.mountTable(), name).Flags, Recursive: c&0x8000 != 0}
		if c&1 == 0 {
			m.Target = name
		}
		if num == 467 && e != 0 {
			if c&1 == 0 {
				return -22
			}
			set, clear, err := t.mountAttr(d, e)
			if err != 0 {
				return err
			}
			m.Flags = m.Flags&^clear | set
		}
		node, ex := t.fs().Open(name, 0x200000, 0)
		if ex != nil {
			return errno(ex)
		}
		id := t.addfd(&file{name: name, node: node, flags: 0x200000, mount: &mountContext{Mount: m, Tree: true}}, 0, c&cloexec != 0)
		if id < 0 {
			node.Close()
		}
		return id
	case 429:
		if e&^0x77 != 0 {
			return -22
		}
		to, err := t.mountPath(c, d, e&64 != 0)
		if err != 0 {
			return err
		}
		from, err := t.mountPath(a, b, e&4 != 0)
		if err != 0 {
			return err
		}
		if name, _ := t.String(b); f != nil && f.mount != nil && f.mount.Tree && e&4 != 0 && name == "" {
			ctx := f.mount
			if ctx.Mount.Target == "" {
				m := ctx.Mount
				m.Target = to
				if ex := t.fs().MountGuest(m); ex != nil {
					return errno(ex)
				}
				ctx.Mount.Target = to
				return 0
			}
			return t.moveMount(ctx.Mount.Target, to)
		}
		return t.moveMount(from, to)
	case 430:
		if b&^1 != 0 {
			return -22
		}
		kind, ok := t.String(a)
		if !ok {
			return -14
		}
		m, err := t.newMount(kind)
		if err != 0 || kind == "bind" {
			return -19
		}
		return t.addfd(&file{name: "anon_inode:[fscontext]", mount: &mountContext{Mount: m}}, 0, b != 0)
	case 431:
		return t.configMount(f, b, c, d)
	case 432:
		if f == nil {
			return -9
		}
		if b&^1 != 0 || c&^15 != 0 || f.mount == nil || !f.mount.Ready {
			return -22
		}
		m := f.mount.Mount
		m.Flags |= c
		return t.addfd(&file{name: "anon_inode:[mount]", flags: 0x200000, mount: &mountContext{Mount: m, Tree: true}}, 0, b != 0)
	case 433:
		if c&^15 != 0 {
			return -22
		}
		name, err := t.mountPath(a, b, c&8 != 0)
		if err != 0 {
			return err
		}
		m := mountFor(t.mountTable(), name)
		if m.Target != name || m.ID <= 5 {
			return -22
		}
		return t.addfd(&file{name: "anon_inode:[fscontext]", mount: &mountContext{Mount: m}}, 0, c&1 != 0)
	case 442:
		if c&^0x9900 != 0 {
			return -22
		}
		name, err := t.mountPath(a, b, c&0x1000 != 0)
		if err != 0 {
			return err
		}
		set, clear, err := t.mountAttr(d, e)
		if err != 0 {
			return err
		}
		if c&0x1000 != 0 && f != nil && f.mount != nil && f.mount.Tree && f.mount.Mount.Target == "" {
			f.mount.Mount.Flags = f.mount.Mount.Flags&^clear | set
			return 0
		}
		return errno(t.fs().UpdateGuest(name, set, clear, c&0x8000 != 0))
	case 457, 458:
		return t.queryMount(num, a, b, c, d)
	}
	return -22
}
