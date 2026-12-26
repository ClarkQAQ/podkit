package linux

// Linux v7.3 arch/x86/kernel/ioport.c checks the unsigned port range
// before CAP_SYS_RAWIO. Guests start at IOPL 0 with no enabled ports.
func (t *task) ioPermission(from, count uint64, enable bool) int64 {
	if end := from + count; end <= from || end > 1<<16 {
		return -22
	}
	if !enable {
		return 0
	}
	return t.machineControl(capSysRawIO)
}

func (t *task) ioPrivilege(level uint32) int64 {
	if level > 3 {
		return -22
	}
	if level == 0 {
		return 0
	}
	return t.machineControl(capSysRawIO)
}

// Only a kernel-installed return-probe trampoline may issue uretprobe.
// arch/x86/kernel/uprobes.c forces SIGILL on all other callers.
func (t *task) invalidReturnProbe() int64 {
	const sigill = 4
	const bit = 1 << (sigill - 1)
	if t.Mask&bit != 0 || t.ignored(sigill) {
		t.Mask &^= bit
		action := t.Actions[sigill]
		action[0] = 0
		t.setAction(sigill, action)
	}
	t.queueSignal(sigill, signalInfo{Code: 128}) // SI_KERNEL
	return -1
}

const ldtEntries = 8192

// As in arch/x86/kernel/ldt.c, modify_ldt operates on the address space.
// The x86-64 syscall ABI zero-extends its int result, even for errno.
func (t *task) modifyLDT(op uint32, ptr, size uint64) int32 {
	switch op {
	case 0, 2:
		if op == 0 && len(t.LDT) == 0 {
			return 0
		}
		size = min(size, ldtEntries*8)
		if op == 2 {
			size = min(size, 128)
		}
		buf := make([]byte, size)
		if op == 0 {
			copy(buf, t.LDT)
		}
		if !t.Write(ptr, buf) {
			return -14
		}
		return int32(size)
	case 1, 0x11:
		var raw [16]byte
		if size != uint64(len(raw)) {
			return -22
		}
		if !t.Read(ptr, raw[:]) {
			return -14
		}
		index := int(le.Uint32(raw[:]))
		if index >= ldtEntries {
			return -22
		}
		entry, ok := ldtDescriptor(le.Uint32(raw[4:]), le.Uint32(raw[8:]), raw[12], op == 1)
		if !ok {
			return -22
		}

		// Fork initially shares the immutable slice. Replace it for all
		// CLONE_VM peers together, leaving separate address spaces intact.
		table := make([]byte, max(len(t.LDT), 8*(index+1)))
		copy(table, t.LDT)
		copy(table[8*index:], entry[:])
		t.LDT = table
		for _, peer := range t.tasks {
			if peer.Space == t.Space {
				peer.LDT = table
			}
		}
		return 0
	}
	return -38
}

// Pack user_desc as an x86 user segment. The long-mode flag is ignored,
// matching fill_ldt in arch/x86/include/asm/desc.h.
func ldtDescriptor(base, limit uint32, flags byte, old bool) ([8]byte, bool) {
	var d [8]byte
	contents := flags >> 1 & 3
	if contents == 3 && (old || flags&0x20 == 0) {
		return d, false
	}
	if base == 0 && limit == 0 && (old || flags&0x7f == 0x28) {
		return d, true
	}
	le.PutUint16(d[:], uint16(limit))
	le.PutUint16(d[2:], uint16(base))
	d[4] = byte(base >> 16)
	d[5] = 0xf3 | contents<<2 // present, ring 3, code/data, writable, accessed
	if flags&8 != 0 {
		d[5] &^= 2
	}
	if flags&0x20 != 0 {
		d[5] &^= 0x80
	}
	d[6] = byte(limit>>16)&0xf | (flags&1)<<6 | (flags&0x10)<<3
	if !old && flags&0x40 != 0 {
		d[6] |= 0x10
	}
	d[7] = byte(base >> 24)
	return d, true
}
