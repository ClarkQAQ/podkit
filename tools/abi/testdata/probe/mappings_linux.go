package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	mapRW     = unix.PROT_READ | unix.PROT_WRITE
	mapAnon   = unix.MAP_PRIVATE | unix.MAP_ANON
	moveFixed = unix.MREMAP_MAYMOVE | unix.MREMAP_FIXED
)

// Keep all fixed addresses within allocations owned by this probe. Compare
// content via process_vm_readv so an unexpected hole yields errno, not SIGSEGV.
func (c checks) mappingByte(name string, addr uintptr) {
	var b byte
	_, err := unix.ProcessVMReadv(unix.Getpid(), []unix.Iovec{{Base: &b, Len: 1}}, []unix.RemoteIovec{{Base: addr, Len: 1}}, 0)
	c.record("mapping."+name, b, err)
}

func (c checks) mappingCall(name string, num, a, b, d uintptr) bool {
	_, _, errno := unix.Syscall(num, a, b, d)
	return c.record("mapping."+name, nil, syscallError(errno))
}

func (c checks) remapCall(name string, addr, length, size, flags, dest uintptr) bool {
	result, _, errno := unix.Syscall6(unix.SYS_MREMAP, addr, length, size, flags, dest, 0)
	if flags&unix.MREMAP_FIXED == 0 {
		dest = addr
	}
	return c.record("mapping."+name, result == dest, syscallError(errno))
}

func (c checks) mappings() {
	p := uintptr(os.Getpagesize())
	mem, err := unix.Mmap(-1, 0, int(8*p), mapRW, mapAnon)
	if !c.record("mapping.arena", nil, err) {
		return
	}
	defer unix.Munmap(mem)
	a := uintptr(unsafe.Pointer(&mem[0]))
	for _, tc := range []struct {
		name                      string
		addr, size, flags, offset uintptr
	}{
		{"zero", 0, 0, mapAnon, 0},
		{"no_type", 0, p, unix.MAP_ANON, 0},
		{"bad_type", 0, p, unix.MAP_ANON | unix.MAP_SHARED_VALIDATE, 0},
		{"bad_offset", 0, p, mapAnon, 1},
		{"fixed_unaligned", a + 1, p, mapAnon | unix.MAP_FIXED, 0},
		{"noreplace", a, p, mapAnon | unix.MAP_FIXED_NOREPLACE, 0},
	} {
		v, _, e := unix.Syscall6(unix.SYS_MMAP, tc.addr, tc.size, mapRW, tc.flags, ^uintptr(0), tc.offset)
		if c.record("mapping.mmap_"+tc.name, nil, syscallError(e)) && tc.addr == 0 {
			unix.Syscall(unix.SYS_MUNMAP, v, tc.size, 0)
		}
	}
	call := c.mappingCall
	call("munmap_zero", unix.SYS_MUNMAP, a, 0, 0)
	call("munmap_unaligned", unix.SYS_MUNMAP, a+1, p, 0)
	call("protect_zero", unix.SYS_MPROTECT, a, 0, unix.PROT_NONE)
	call("protect_zero_invalid_prot", unix.SYS_MPROTECT, a, 0, 0x80000000)
	call("protect_bad_prot", unix.SYS_MPROTECT, a, p, 0x80000000)
	call("protect_unaligned", unix.SYS_MPROTECT, a+1, p, mapRW)
	call("protect_rounded", unix.SYS_MPROTECT, a, p+1, unix.PROT_READ)
	call("protect_second_write", unix.SYS_GETRANDOM, a+p, 1, 0)
	call("protect_restore", unix.SYS_MPROTECT, a, p*2, mapRW)
	call("advise_zero", unix.SYS_MADVISE, a, 0, unix.MADV_NORMAL)
	call("advise_zero_bad", unix.SYS_MADVISE, a, 0, 0x7fff)
	call("advise_unaligned", unix.SYS_MADVISE, a+1, p, unix.MADV_DONTNEED)
	call("advise_remove_private", unix.SYS_MADVISE, a, p, unix.MADV_REMOVE)
	call("advise_populate", unix.SYS_MADVISE, a, p+1, unix.MADV_POPULATE_WRITE)
	call("hole", unix.SYS_MUNMAP, a+2*p, p, 0)
	call("advise_normal_hole", unix.SYS_MADVISE, a+p, 3*p, unix.MADV_NORMAL)
	call("advise_discard_hole", unix.SYS_MADVISE, a+p, 3*p, unix.MADV_DONTNEED)
	call("seal_hole", unix.SYS_MSEAL, a+p, 3*p, 0)
	call("protect_hole", unix.SYS_MPROTECT, a+p, 3*p, unix.PROT_READ)
	call("protect_before_hole_write", unix.SYS_GETRANDOM, a+p, 1, 0)
	call("protect_after_hole_write", unix.SYS_GETRANDOM, a+3*p, 1, 0)
	call("protect_after_failed_seal", unix.SYS_MPROTECT, a+p, p, mapRW)
	c.homeNode(a, p)
	c.remapRanges()
	c.sealedRanges()
	c.memfdSeals()
}

func (c checks) homeNode(a, p uintptr) {
	home := func(name string, start, size, node, flags uintptr) {
		_, _, err := unix.Syscall6(unix.SYS_SET_MEMPOLICY_HOME_NODE, start, size, node, flags, 0, 0)
		c.record("mapping.home_"+name, nil, syscallError(err))
	}
	home("zero", a, 0, 0, 0)
	home("unaligned", a+1, p, 0, 0)
	home("bad_flags", a, p, 0, 1)
	home("bad_node", a, p, ^uintptr(0), 0)
	home("default", a, p, 0, 0)
	home("hole", a+2*p, p, 0, 0)
	mask := uint64(1)
	bind := func(name string, addr, mode uintptr) {
		_, _, err := unix.Syscall6(unix.SYS_MBIND, addr, p, mode, uintptr(unsafe.Pointer(&mask)), 64, 0)
		c.record("mapping.mbind_"+name, nil, syscallError(err))
	}
	bind("bind", a, 2)
	home("bind", a, 1, 0, 0)
	home("span_hole", a, 3*p, 0, 0)
	bind("preferred", a+p, 1)
	home("preferred", a+p, p, 0, 0)
	home("mixed", a, 2*p, 0, 0)
	bind("preferred_many", a+p, 5)
	home("preferred_many", a+p, p, 0, 0)
}

func (c checks) remapRanges() {
	p := uintptr(os.Getpagesize())
	mem, err := unix.Mmap(-1, 0, int(16*p), mapRW, mapAnon)
	if !c.record("mapping.move_arena", nil, err) {
		return
	}
	defer unix.Munmap(mem)
	a := uintptr(unsafe.Pointer(&mem[0]))
	mem[0], mem[p], mem[p*2] = 17, 18, 19
	move := c.remapCall
	move("move_unaligned", a+1, p, p, 0, 0)
	move("move_zero_new", a, p, 0, 0, 0)
	move("move_zero_private", a, 0, p, moveFixed, a+8*p)
	move("move_flags", a, p, p, 8, 0)
	move("move_overlap", a, 2*p, 2*p, moveFixed, a+p)
	move("move_bad_dest", a, p, p, moveFixed, a+8*p+1)
	move("move_without_maymove", a+3*p, p, p, unix.MREMAP_FIXED, a+8*p)
	move("retain_without_maymove", a+4*p, p, p, unix.MREMAP_DONTUNMAP, 0)
	move("retain_resize", a+5*p, p, 2*p, moveFixed|unix.MREMAP_DONTUNMAP, a+8*p)
	move("move_expand_busy", a, p, 2*p, 0, 0)
	if move("move_fixed", a, p+1, 2*p, moveFixed, a+10*p) {
		c.mappingByte("move_first", a+10*p)
		c.mappingByte("move_second", a+11*p)
		c.mappingByte("move_vacated", a)
		move("shrink", a+10*p, 2*p, p, 0, 0)
		c.mappingByte("shrink_tail", a+11*p)
		move("expand_free", a+10*p, p, 2*p, 0, 0)
		c.mappingByte("expand_tail", a+11*p)
	}
	if move("retain_fixed", a+2*p, p, p, moveFixed|unix.MREMAP_DONTUNMAP, a+13*p) {
		c.mappingByte("retain_source", a+2*p)
		c.mappingByte("retain_target", a+13*p)
	}
	shared, err := unix.Mmap(-1, 0, int(3*p), mapRW, unix.MAP_SHARED|unix.MAP_ANON)
	if !c.record("mapping.move_shared", nil, err) {
		return
	}
	defer unix.Munmap(shared)
	s := uintptr(unsafe.Pointer(&shared[0]))
	shared[0] = 20
	if move("duplicate_shared", s, 0, p, moveFixed, s+p) {
		shared[0] = 21
		c.mappingByte("duplicate_alias", s+p)
	}
	if move("retain_shared", s, p, p, moveFixed|unix.MREMAP_DONTUNMAP, s+2*p) {
		c.mappingByte("retain_shared_source", s)
		c.mappingByte("retain_shared_target", s+2*p)
	}
}

func (c checks) sealedRanges() {
	p := uintptr(os.Getpagesize())
	mem, err := unix.Mmap(-1, 0, int(6*p), mapRW, mapAnon)
	if !c.record("mapping.seal_arena", nil, err) {
		return
	}
	// Seals are irreversible. Sealed pages live until the probe exits.
	a := uintptr(unsafe.Pointer(&mem[0]))
	mem[0], mem[p] = 31, 32
	call := c.mappingCall
	call("seal_zero", unix.SYS_MSEAL, a, 0, 0)
	call("seal_unaligned", unix.SYS_MSEAL, a+1, p, 0)
	call("seal_protect_first", unix.SYS_MPROTECT, a, p, unix.PROT_READ)
	if !call("seal_rounded", unix.SYS_MSEAL, a, p+1, 0) {
		unix.Munmap(mem)
		return
	}
	call("seal_again", unix.SYS_MSEAL, a, p, 0)
	call("seal_protect_same", unix.SYS_MPROTECT, a, p, unix.PROT_READ)
	call("seal_protect_write", unix.SYS_MPROTECT, a, p, mapRW)
	call("seal_protect_none", unix.SYS_MPROTECT, a+p, p, unix.PROT_NONE)
	call("seal_advise_readonly", unix.SYS_MADVISE, a, p, unix.MADV_DONTNEED)
	call("seal_advise_writable", unix.SYS_MADVISE, a+p, p, unix.MADV_DONTNEED)
	call("seal_advise_normal", unix.SYS_MADVISE, a, p, unix.MADV_NORMAL)
	call("seal_advise_free", unix.SYS_MADVISE, a, p, unix.MADV_FREE)
	call("seal_advise_dontfork", unix.SYS_MADVISE, a, p, unix.MADV_DONTFORK)
	c.mappingByte("seal_first", a)
	c.mappingByte("seal_second", a+p)
	c.remapCall("seal_no_resize", a, p, p, 0, 0)
	c.remapCall("seal_move_from", a, p, p, moveFixed, a+3*p)
	c.remapCall("seal_move_to", a+4*p, p, p, moveFixed, a)
	_, _, e := unix.Syscall6(unix.SYS_MMAP, a, p, mapRW, mapAnon|unix.MAP_FIXED, ^uintptr(0), 0)
	c.record("mapping.seal_replace", nil, syscallError(e))
	call("seal_unmap_overlap", unix.SYS_MUNMAP, a+p, 2*p, 0)
	call("seal_unmap_adjacent", unix.SYS_MUNMAP, a+2*p, 4*p, 0)
	call("seal_unmap", unix.SYS_MUNMAP, a, p, 0)
	c.mappingByte("seal_preserved", a)
}

func (c checks) memfdSeals() {
	p := os.Getpagesize()
	create := func(name string, flags int) int {
		fd, err := unix.MemfdCreate("seals", flags|unix.MFD_CLOEXEC)
		c.record("mapping.memfd_"+name, nil, err)
		return fd
	}
	add := func(name string, fd, flags int) {
		_, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, flags)
		c.record("mapping.memfd_"+name, nil, err)
	}
	get := func(name string, fd int) {
		s, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
		c.record("mapping.memfd_"+name, s, err)
	}
	if fd := create("bad_flags", 0x100); fd >= 0 {
		unix.Close(fd)
	}
	if fd := create("conflict", unix.MFD_NOEXEC_SEAL|unix.MFD_EXEC); fd >= 0 {
		unix.Close(fd)
	}
	if fd := create("default", 0); fd >= 0 {
		get("default_seals", fd)
		add("locked", fd, unix.F_SEAL_GROW)
		unix.Close(fd)
	}
	if fd := create("noexec", unix.MFD_NOEXEC_SEAL); fd >= 0 {
		get("noexec_seals", fd)
		c.record("mapping.memfd_noexec_chmod", nil, unix.Fchmod(fd, 0700))
		unix.Close(fd)
	}
	if fd := create("exec", unix.MFD_EXEC|unix.MFD_ALLOW_SEALING); fd >= 0 {
		add("seal_exec", fd, unix.F_SEAL_EXEC)
		get("exec_seals", fd)
		unix.Close(fd)
	}
	fd := create("allow", unix.MFD_ALLOW_SEALING)
	if fd < 0 {
		return
	}
	defer unix.Close(fd)
	get("initial", fd)
	add("unknown", fd, 0x40)
	if !c.record("mapping.memfd_size", nil, unix.Ftruncate(fd, int64(p))) {
		return
	}
	mem, err := unix.Mmap(fd, 0, p, mapRW, unix.MAP_SHARED)
	if !c.record("mapping.memfd_shared", nil, err) {
		return
	}
	add("write_busy", fd, unix.F_SEAL_WRITE)
	add("future_write", fd, unix.F_SEAL_FUTURE_WRITE)
	get("future_seals", fd)
	n, err := unix.Pwrite(fd, []byte{2}, 0)
	c.record("mapping.memfd_pwrite", n, err)
	mem[0] = 7
	var b [1]byte
	_, err = unix.Pread(fd, b[:], 0)
	c.record("mapping.memfd_existing", b[0], err)
	c.record("mapping.memfd_old_read", nil, unix.Mprotect(mem, unix.PROT_READ))
	add("write_busy_readonly", fd, unix.F_SEAL_WRITE)
	c.record("mapping.memfd_old_write", nil, unix.Mprotect(mem, mapRW))
	c.record("mapping.memfd_unmap", nil, unix.Munmap(mem))
	if m, err := unix.Mmap(fd, 0, p, mapRW, unix.MAP_SHARED); c.record("mapping.memfd_new_write", nil, err) {
		unix.Munmap(m)
	}
	if m, err := unix.Mmap(fd, 0, p, mapRW, unix.MAP_PRIVATE); c.record("mapping.memfd_private", nil, err) {
		unix.Munmap(m)
	}
	if m, err := unix.Mmap(fd, 0, p, unix.PROT_READ, unix.MAP_SHARED); c.record("mapping.memfd_new_read", nil, err) {
		c.record("mapping.memfd_upgrade", nil, unix.Mprotect(m, mapRW))
		add("seal_write", fd, unix.F_SEAL_WRITE)
		if dst, err := unix.Mmap(-1, 0, p, mapRW, mapAnon); c.record("mapping.memfd_move_space", nil, err) {
			from, to := uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&dst[0]))
			if c.remapCall("memfd_move", from, uintptr(p), uintptr(p), moveFixed, to) {
				c.record("mapping.memfd_moved_upgrade", nil, unix.Mprotect(dst, mapRW))
			}
			unix.Munmap(dst)
		}
		unix.Munmap(m)
	}
	add("size_seals", fd, unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)
	c.record("mapping.memfd_shrink", nil, unix.Ftruncate(fd, 0))
	c.record("mapping.memfd_grow", nil, unix.Ftruncate(fd, int64(2*p)))
	c.record("mapping.memfd_same", nil, unix.Ftruncate(fd, int64(p)))
	add("seal_seal", fd, unix.F_SEAL_SEAL)
	add("after_lock", fd, 0)
	get("final", fd)
}
