package linux

const (
	capSetGID    = 6
	capSetUID    = 7
	capSysModule = 16
	capSysRawIO  = 17
	capSysAdmin  = 21
	capSysBoot   = 22
)

// Linux v7.3 kernel/{kexec,kexec_file,reboot,module/main}.c and mm/swapfile.c
// check capabilities before copying arguments or opening files. PodKit has
// no guest kernel image, module loader, swap controller or raw I/O hardware.
func (t *task) machineControl(capability int) int64 {
	if !t.hasCapability(capability) {
		return -1 // EPERM
	}
	return -95 // EOPNOTSUPP
}

func (t *task) swapOn(flags uint32) int64 {
	// mm/swapfile.c checks SWAP_FLAGS_VALID before CAP_SYS_ADMIN.
	const valid = 0x7fff | 0x8000 | 0x10000 | 0x20000 | 0x40000
	if flags & ^uint32(valid) != 0 {
		return -22
	}
	return t.machineControl(capSysAdmin)
}
