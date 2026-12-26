package linux

import (
	"crypto/rand"
	"maps"
	"slices"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// Linux 7.3 UAPI, include/uapi/linux/landlock.h.
const (
	llExecute uint64 = 1 << iota
	llWrite
	llRead
	llReadDir
	llRemoveDir
	llRemoveFile
	llMakeChar
	llMakeDir
	llMakeReg
	llMakeSock
	llMakeFIFO
	llMakeBlock
	llMakeSym
	llRefer
	llTruncate
	llIoctl
	llResolveUnix

	llFile  = llExecute | llWrite | llRead | llTruncate | llIoctl | llResolveUnix
	llAllFS = llResolveUnix<<1 - 1
)

const (
	llBindTCP uint64 = 1 << iota
	llConnectTCP
	llBindUDP
	llConnectUDP
)

const (
	llMaxLayers   = 16
	llUnixScope   = 1
	llSignalScope = 2
	llTSync       = 8
	llNoNewPrivs  = 16
)

// An open file description owns a mutable ruleset. A restricted task
// inherits immutable layers, each with an identity stable across snapshots.
type landlockRuleset struct {
	ID                            [16]byte
	FS, Net, Scope                uint64
	QuietFS, QuietNet, QuietScope uint64
	Paths                         map[landlockObject]uint64
	Ports                         map[uint16]uint64
}

type landlockDomain []landlockRuleset

func (t *task) landlockCreate(ptr, size uint64, flags uint32) int64 {
	if flags != 0 {
		if ptr != 0 || size != 0 {
			return -22
		}
		switch flags {
		case 1:
			return 11
		case 2:
			// TCP identification, same-process signals, disconnected
			// directories and whiteout creation (Linux errata 1–4).
			return 15
		}
		return -22
	}
	if ptr == 0 {
		return -14
	}
	var a [48]byte
	if err := t.readStruct(ptr, size, 8, a[:]); err != 0 {
		return err
	}
	r := &landlockRuleset{
		FS: le.Uint64(a[:]), Net: le.Uint64(a[8:]), Scope: le.Uint64(a[16:]),
		QuietFS: le.Uint64(a[24:]), QuietNet: le.Uint64(a[32:]), QuietScope: le.Uint64(a[40:]),
	}
	if r.FS&^llAllFS != 0 || r.Net&^15 != 0 || r.Scope&^3 != 0 ||
		r.QuietFS&^r.FS != 0 || r.QuietNet&^r.Net != 0 || r.QuietScope&^r.Scope != 0 {
		return -22
	}
	if r.FS|r.Net|r.Scope == 0 {
		return -42
	}
	return t.addfd(&file{name: "anon_inode:[landlock-ruleset]", flags: 2, ruleset: r}, 0, true)
}

func (t *task) landlockFD(fd int32) (*landlockRuleset, int64) {
	f := t.fds[int(fd)]
	if f == nil || f.flags&0x200000 != 0 {
		return nil, -9
	}
	if f.ruleset == nil {
		return nil, -77
	}
	return f.ruleset, 0
}

func (t *task) landlockAdd(fd int32, kind uint32, ptr uint64, flags uint32) int64 {
	if flags > 1 {
		return -22
	}
	r, err := t.landlockFD(fd)
	if err != 0 {
		return err
	}
	var b [16]byte
	var size int
	var handled, quiet uint64
	switch kind {
	case 1:
		size, handled, quiet = 12, r.FS, r.QuietFS
	case 2:
		size, handled, quiet = 16, r.Net, r.QuietNet
	default:
		return -22
	}
	if !t.Read(ptr, b[:size]) {
		return -14
	}
	access := le.Uint64(b[:])
	if flags == 0 && access == 0 {
		return -42
	}
	if access&^handled != 0 || flags == 1 && quiet == 0 {
		return -22
	}
	if kind == 2 {
		port := le.Uint64(b[8:])
		if port > 65535 {
			return -22
		}
		if r.Ports == nil {
			r.Ports = make(map[uint16]uint64)
		}
		r.Ports[uint16(port)] |= access
		return 0
	}
	f := t.fds[int(int32(le.Uint32(b[8:])))]
	if f == nil {
		return -9
	}
	object, mode, ok := t.landlockAnchor(f)
	if !ok {
		return -77
	}
	if mode&vfs.TypeMask != vfs.Directory && access&^llFile != 0 {
		return -22
	}
	if r.Paths == nil {
		r.Paths = make(map[landlockObject]uint64)
	}
	r.Paths[object] |= access
	return 0
}

func (t *task) landlockRestrict(fd int32, flags uint32) int64 {
	if flags&^31 != 0 {
		return -22
	}
	// The guest's capability sets are empty, including CAP_SYS_ADMIN.
	nnp := t.NoNewPrivs || flags&llNoNewPrivs != 0
	if !nnp {
		return -1
	}
	domain := t.Landlock
	// As with CONFIG_SECURITY_LANDLOCK_LOG=n, audit flags do not
	// generate messages or affect which accesses are granted.
	if fd != -1 || flags&^llTSync != 4 {
		r, err := t.landlockFD(fd)
		if err != 0 {
			return err
		}
		if len(domain) >= llMaxLayers {
			return -7
		}
		layer := *r
		rand.Read(layer.ID[:])
		layer.Paths, layer.Ports = maps.Clone(r.Paths), maps.Clone(r.Ports)
		domain = append(slices.Clip(domain), layer)
	}
	if flags&llTSync != 0 {
		for _, p := range t.tasks {
			if p.Group == t.Group && !p.Exited {
				p.Landlock, p.NoNewPrivs = domain, nnp
			}
		}
	}
	t.Landlock, t.NoNewPrivs = domain, nnp
	return 0
}

func (d landlockDomain) contains(other landlockDomain, index int) bool {
	return index < len(other) && d[index].ID == other[index].ID
}

func (t *task) landlockTrace(other *task) bool {
	return len(t.Landlock) == 0 || t.Group == other.Group || t.Landlock.contains(other.Landlock, len(t.Landlock)-1)
}

func (t *task) landlockSignal(other *task) bool {
	if t.Group != other.Group {
		for i, r := range t.Landlock {
			if r.Scope&llSignalScope != 0 && !t.Landlock.contains(other.Landlock, i) {
				return false
			}
		}
	}
	return true
}
