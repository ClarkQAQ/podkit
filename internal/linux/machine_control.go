package linux

import (
	"debug/elf"
	"math/bits"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const (
	capDACReadSearch = 2
	capSetGID        = 6
	capSetUID        = 7
	capSysModule     = 16
	capSysRawIO      = 17
	capSysChroot     = 18
	capSysPacct      = 20
	capSysAdmin      = 21
	capSysBoot       = 22
	capSysNice       = 23
	capSysResource   = 24
	capSysTime       = 25
	capSysTTYConfig  = 26
	capSyslog        = 34
)

// PodKit has no host-facing kernel loader, raw hardware or swap backend.
func (t *task) machineControl(capability int) int64 {
	if !t.hasCapability(capability) {
		return -1
	}
	return -95
}

func (t *task) reboot(magic1, magic2, cmd uint32, arg uint64) int64 {
	if !t.hasCapability(capSysBoot) {
		return -1
	}
	if magic1 != 0xfee1dead {
		return -22
	}
	switch magic2 {
	case 672274793, 85072278, 369367448, 537993216:
	default:
		return -22
	}
	switch cmd {
	case 0x89abcdef, 0:
		t.cadDisabled = cmd == 0
		return 0
	case 0xa1b2c3d4:
		if _, ok := t.String(arg); !ok {
			return -14
		}
	case 0x01234567, 0xcdef0123, 0x4321fedc, 0xd000fce2, 0x45584543:
	default:
		return -22
	}
	return -95
}

func (t *task) elfMachine() elf.Machine {
	if t.isX86() {
		return elf.EM_X86_64
	}
	return elf.EM_AARCH64
}

// Linux accepts unloading an empty kexec slot. There is no loaded image
// until an image installation succeeds.
func (t *task) kexecLoad(count, segments, flags uint64) int64 {
	if !t.hasCapability(capSysBoot) {
		return -1
	}
	arch := uint64(t.elfMachine())
	if flags&^uint64(0xffff000f) != 0 || flags>>16 != 0 && flags>>16 != arch || count > 16 {
		return -22
	}
	if count == 0 {
		return 0
	}
	var data [16 * 32]byte
	if !t.Read(segments, data[:count*32]) {
		return -14
	}
	return -95
}

func (t *task) kexecFileLoad(fd int32, flags uint64) int64 {
	if !t.hasCapability(capSysBoot) {
		return -1
	}
	if flags&^63 != 0 {
		return -22
	}
	if flags&1 != 0 {
		return 0
	}
	if f := t.fds[int(fd)]; f == nil || f.flags&0x200000 != 0 {
		return -9
	}
	return -95
}

func (t *task) module(num, a, b, c uint64) int64 {
	if !t.hasCapability(capSysModule) {
		return -1
	}
	switch num {
	case 105:
		var header [64]byte
		if b < 64 {
			return -8
		}
		if !t.Read(a, header[:]) {
			return -14
		}
		return t.moduleHeader(header[:], b)
	case 106:
		if _, ok := t.String(a); !ok {
			return -14
		}
		return -2
	case 273:
		if uint32(c)&^7 != 0 {
			return -22
		}
		f := t.fds[int(int32(a))]
		if f == nil || f.flags&0x200001 != 0 {
			return -9
		}
		if f.node == nil {
			return -22
		}
		st := f.node.Stat()
		if st.Mode&vfs.TypeMask != vfs.Regular {
			return -22
		}
		if t.hasOpenInode(st.Ino, true) {
			return -26
		}
		if st.Size <= 0 {
			return -22
		}
		if st.Size > 1<<31-1 {
			return -27
		}
		if c&4 != 0 {
			return -95
		}
		var header [64]byte
		n, err := f.node.ReadAt(header[:], 0)
		if n < len(header) && st.Size >= int64(len(header)) && err != nil {
			return errno(err)
		}
		return t.moduleHeader(header[:n], uint64(st.Size))
	}
	return -95
}

func (t *task) moduleHeader(h []byte, size uint64) int64 {
	if len(h) < 64 || string(h[:4]) != elf.ELFMAG || elf.Type(le.Uint16(h[16:])) != elf.ET_REL ||
		elf.Machine(le.Uint16(h[18:])) != t.elfMachine() || le.Uint16(h[58:]) != 64 {
		return -8
	}
	off, count := le.Uint64(h[40:]), uint64(le.Uint16(h[60:]))
	if off >= size || count == 0 || count*64 > size-off || uint64(le.Uint16(h[62:])) >= count {
		return -8
	}
	return -95
}

func (t *task) swap(path uint64, flags uint32, enable bool) int64 {
	// mm/swapfile.c checks SWAP_FLAGS_VALID before CAP_SYS_ADMIN.
	if flags&^0x7ffff != 0 {
		return -22
	}
	if !t.hasCapability(capSysAdmin) {
		return -1
	}
	name, code := t.resolvePath(atCWD, path, true)
	if code != 0 {
		return code
	}
	node, err := t.fs().Lookup(name, true)
	if err != nil {
		return errno(err)
	}
	if node.IsDir() {
		return -21
	}
	pages := node.Stat().Size / memory.PageSize
	if !enable || pages < 2 {
		return -22
	}
	var header [memory.PageSize]byte
	if n, err := node.ReadAt(header[:], 0); err != nil {
		return errno(err)
	} else if n != len(header) || string(header[len(header)-10:]) != "SWAPSPACE2" {
		return -22
	}
	version, last := le.Uint32(header[1024:]), le.Uint32(header[1028:])
	if bits.ReverseBytes32(version) == 1 {
		version, last = 1, bits.ReverseBytes32(last)
	}
	if version != 1 || last == 0 || int64(last) >= pages || le.Uint32(header[1032:]) != 0 {
		return -22
	}
	return -95
}
