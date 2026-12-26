package linux

import (
	"fmt"
	"maps"
	"slices"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const cloneMount = 1 << 17
const cloneUTS = 1 << 26

type utsName struct{ Host, Domain string }
type namespace struct{ ID, Type uint64 }

var nsKinds = map[string]namespace{
	"ipc": {1, 1 << 27}, "uts": {2, cloneUTS}, "user": {3, 1 << 28}, "pid": {4, 1 << 29},
	"cgroup": {5, 1 << 25}, "time": {6, 1 << 7}, "net": {7, 1 << 30}, "mnt": {8, 1 << 17},
}

func (t *task) namespace(kind string) namespace {
	n := nsKinds[kind]
	if n.Type == cloneUTS && t.UTS != 0 {
		n.ID = t.UTS
	}
	if n.Type == cloneMount && t.MntNS != 0 {
		n.ID = t.MntNS
	}
	return n
}
func (n namespace) ino() uint64 {
	if n.ID <= 8 {
		return 0xf0000000 - n.ID
	}
	return 0xf0000000 + n.ID
}
func (n namespace) link(kind string) string { return fmt.Sprintf("%s:[%d]", kind, n.ino()) }
func (t *task) utsName() utsName {
	if t.UTS != 0 {
		return t.uts[t.UTS]
	}
	return utsName{t.Hostname, t.domain}
}
func (t *task) hostName() string { return t.utsName().Host }
func (t *task) setName(host bool, value string) {
	u := t.utsName()
	if host {
		u.Host = value
	} else {
		u.Domain = value
	}
	if t.UTS == 0 {
		t.Hostname, t.domain = u.Host, u.Domain
	} else {
		t.uts[t.UTS] = u
	}
}
func (t *task) newUTS() {
	if t.uts == nil {
		t.uts = map[uint64]utsName{}
	}
	u := t.utsName()
	t.UTS = t.nextNS()
	t.uts[t.UTS] = u
}

func (t *task) unshare(flags uint64) int64 {
	if flags & ^uint64(cloneUTS|cloneMount|0x600) != 0 {
		return -22
	}
	if flags&(cloneUTS|cloneMount) != 0 && !t.hasCapability(capSysAdmin) {
		return -1
	}
	if flags&cloneUTS != 0 {
		id := t.UTS
		t.newUTS()
		t.releaseNS(id)
	}
	if flags&cloneMount != 0 {
		id := t.MntNS
		t.newMountNS()
		t.releaseNS(id)
		flags |= 0x200
	}
	if flags&0x200 != 0 {
		t.FSGroup = 0
	}
	if flags&0x400 != 0 && t.FileGroup != 0 {
		for _, other := range t.tasks {
			if other != t && !other.Exited && t.FileGroup == other.FileGroup {
				t.fds = maps.Clone(t.fds)
				t.clo = maps.Clone(t.clo)
				for _, f := range t.fds {
					f.refs++
				}
				break
			}
		}
		t.FileGroup = 0
	}
	return 0
}

func (t *task) setns(f *file, flags uint64) int64 {
	defer t.releaseNS(t.MntNS)
	defer t.releaseNS(t.UTS)
	if f == nil {
		return -9
	}
	if f.pidfd != 0 {
		p := t.tasks[f.pidfd]
		if p == nil || p.Exited {
			return -3
		}
		if flags == 0 || flags&^(uint64(cloneUTS|cloneMount)) != 0 {
			return -22
		}
		if !t.hasCapability(capSysAdmin) {
			return -1
		}
		if flags&cloneMount != 0 {
			t.MntNS = p.MntNS
			t.FSGroup = 0
		}
		if flags&cloneUTS != 0 {
			t.UTS = p.UTS
		}
		return 0
	}
	if f.ns.ID == 0 || flags != 0 && flags != f.ns.Type {
		return -22
	}
	if !t.hasCapability(capSysAdmin) {
		return -1
	}
	if f.ns.Type == cloneMount {
		t.MntNS = f.ns.ID
		if t.MntNS == 8 {
			t.MntNS = 0
		}
		t.FSGroup = 0
		return 0
	}
	if f.ns.Type != cloneUTS {
		return -95
	}
	t.UTS = f.ns.ID
	if t.UTS == 2 {
		t.UTS = 0
	}
	return 0
}
func (t *task) listns(ptr, ids, count, flags uint64) int64 {
	if uint32(flags) != 0 {
		return -22
	}
	if count > 1_000_000 {
		return -75
	}
	var b [32]byte
	if !t.Read(ptr, b[:4]) {
		return -14
	}
	if err := t.readStruct(ptr, uint64(le.Uint32(b[:])), 32, b[:]); err != 0 {
		return err
	}
	after, mask, owner := le.Uint64(b[8:]), uint64(le.Uint32(b[16:])), le.Uint64(b[24:])
	if le.Uint32(b[4:]) != 0 {
		return -22
	}
	if mask&^0x7e020080 != 0 {
		return -95
	}
	if owner != 0 && owner != 3 && owner != ^uint64(0) {
		return -2
	}
	seen := map[uint64]bool{}
	add := func(n namespace) {
		if n.ID > after && (mask == 0 || mask&n.Type != 0) {
			seen[n.ID] = true
		}
	}
	for _, n := range nsKinds {
		add(n)
	}
	for _, p := range t.tasks {
		if !p.Exited {
			add(p.namespace("uts"))
			add(p.namespace("mnt"))
		}
		for _, f := range p.fds {
			add(f.ns)
		}
	}
	list := slices.Sorted(maps.Keys(seen))
	list = list[:min(uint64(len(list)), count)]
	if t.words(ids, list...) != 0 {
		return -14
	}
	return int64(len(list))
}

func (t *task) kcmp(pid1, pid2, kind, idx1, idx2 uint64) int64 {
	p, q := t.tasks[int(pid1)], t.tasks[int(pid2)]
	if p == nil || q == nil || p.Exited || q.Exited {
		return -3
	}
	same := false
	switch kind {
	case 0:
		a, b := p.fds[int(idx1)], q.fds[int(idx2)]
		if a == nil || b == nil {
			return -9
		}
		same = a == b
	case 1:
		same = p.Space == q.Space
	case 2:
		same = p == q || p.FileGroup != 0 && p.FileGroup == q.FileGroup
	case 3:
		same = p == q || p.FSGroup != 0 && p.FSGroup == q.FSGroup
	case 4:
		same = p.Group == q.Group
	case 6:
		same = p.semOwner() == q.semOwner()
	default:
		return -22
	}
	if same {
		return 0
	}
	if pid1 < pid2 || pid1 == pid2 && idx1 < idx2 {
		return 1
	}
	return 2
}

func (k *Kernel) nextNS() uint64 {
	k.nsSeq = max(8, k.nsSeq) + 1
	return k.nsSeq
}
func (t *task) fs() *vfs.FS { return t.FS.View(t.MntNS) }
func (t *task) newMountNS() {
	id := t.nextNS()
	t.fs().CloneMounts(id)
	t.MntNS = id
}

func (k *Kernel) releaseNS(id uint64) {
	if id <= 8 {
		return
	}
	for _, p := range k.tasks {
		if !p.Exited && (p.UTS == id || p.MntNS == id) {
			return
		}
		for _, f := range p.fds {
			if f.ns.ID == id || f.node != nil && f.node.MountNamespace() == id {
				return
			}
		}
	}
	if _, ok := k.uts[id]; ok {
		delete(k.uts, id)
	} else {
		k.FS.DropView(id)
	}
}
