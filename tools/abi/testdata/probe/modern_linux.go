package main

import (
	"bytes"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c checks) modern(dir string) {
	c.futex2()
	fd, err := unix.Open(dir+"/modern", unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if !c.record("file.modern_create", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.descriptors(fd)
	c.xattrsAt(uintptr(fd))
	c.fileAttrs(uintptr(fd))
	c.mountQueries(uintptr(fd))
}

func (c checks) futex2() {
	const private32 = 128 | 2 // FUTEX2_PRIVATE | FUTEX2_SIZE_U32
	type waiter struct {
		value    uint64
		addr     *uint32
		flags    uint32
		reserved uint32
	}
	// Value mismatches never block. Invalid timeouts and vector entries
	// must be rejected before comparing the first word.
	a, b := uint32(1), uint32(2)
	v := [2]waiter{{addr: &a, flags: private32}, {addr: &b, flags: private32}}
	bad := unix.Timespec{Nsec: 1_000_000_000}
	n, _, errno := unix.Syscall6(unix.SYS_FUTEX_WAKE, uintptr(unsafe.Pointer(&a)), 1, 1, private32, 0, 0)
	c.record("thread.futex_wake_empty", n, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_WAKE, uintptr(unsafe.Pointer(&a)), 0, 1, private32, 0, 0)
	c.record("thread.futex_wake_zero_mask", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_WAIT, uintptr(unsafe.Pointer(&a)), 0, 1, private32, 0, unix.CLOCK_MONOTONIC)
	c.record("thread.futex_wait_mismatch", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_WAIT, uintptr(unsafe.Pointer(&a)), 0, 1, private32, uintptr(unsafe.Pointer(&bad)), unix.CLOCK_MONOTONIC)
	c.record("thread.futex_wait_invalid_timeout", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_WAITV, uintptr(unsafe.Pointer(&v)), 2, 0, 0, unix.CLOCK_MONOTONIC, 0)
	c.record("thread.futex_waitv_mismatch", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_WAITV, uintptr(unsafe.Pointer(&v)), 2, 0, uintptr(unsafe.Pointer(&bad)), unix.CLOCK_MONOTONIC, 0)
	c.record("thread.futex_waitv_invalid_timeout", nil, syscallError(errno))
	v[1].reserved = 1
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_WAITV, uintptr(unsafe.Pointer(&v)), 2, 0, 0, unix.CLOCK_MONOTONIC, 0)
	c.record("thread.futex_waitv_reserved", nil, syscallError(errno))
	v[1].reserved = 0
	_, _, errno = unix.Syscall6(unix.SYS_FUTEX_REQUEUE, uintptr(unsafe.Pointer(&v)), 0, 1, 1, 0, 0)
	c.record("thread.futex_requeue_mismatch", nil, syscallError(errno))
	v[0].value = uint64(a)
	n, _, errno = unix.Syscall6(unix.SYS_FUTEX_REQUEUE, uintptr(unsafe.Pointer(&v)), 0, 1, 1, 0, 0)
	c.record("thread.futex_requeue_empty", n, syscallError(errno))
	n, _, errno = unix.Syscall(unix.SYS_RSEQ_SLICE_YIELD, 0, 0, 0)
	c.record("thread.rseq_slice_yield", n, syscallError(errno))
}

func (c checks) descriptors(fd int) {
	dup, err := unix.Dup(fd)
	if c.record("file.dup", nil, err) {
		defer unix.Close(dup)
		flags, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0)
		c.record("file.dup_cloexec", flags&unix.FD_CLOEXEC != 0, err)
		c.record("file.close_range_cloexec", nil, unix.CloseRange(uint(dup), uint(dup), unix.CLOSE_RANGE_CLOEXEC))
		flags, err = unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0)
		c.record("file.dup_after_close_range", flags&unix.FD_CLOEXEC != 0, err)
		n, err := unix.Write(dup, []byte("abi"))
		c.record("file.dup_write", n, err)
		pos, err := unix.Seek(fd, 0, unix.SEEK_CUR)
		c.record("file.dup_shared_offset", pos, err)
	}
	c.record("file.faccessat2_empty", nil, unix.Faccessat2(fd, "", unix.F_OK, unix.AT_EMPTY_PATH))
	c.record("file.faccessat2_invalid_flags", nil, unix.Faccessat2(fd, "", unix.F_OK, unix.AT_EMPTY_PATH|1))
	var empty byte
	_, _, errno := unix.Syscall6(unix.SYS_FCHMODAT2, uintptr(fd), uintptr(unsafe.Pointer(&empty)), 0640, unix.AT_EMPTY_PATH, 0, 0)
	c.record("file.fchmodat2_empty", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_FCHMODAT2, uintptr(fd), uintptr(unsafe.Pointer(&empty)), 0600, unix.AT_EMPTY_PATH|1, 0, 0)
	c.record("file.fchmodat2_invalid_flags", nil, syscallError(errno))
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	c.record("file.fchmodat2_mode", st.Mode&0777, err)

	const sysFchroot = 472 // Linux arm64 and amd64, not yet in x/sys/unix.
	_, _, errno = unix.Syscall(sysFchroot, uintptr(fd), 0, 0)
	c.record("file.fchroot_regular", nil, syscallError(errno))
	_, _, errno = unix.Syscall(sysFchroot, ^uintptr(0), 0, 0)
	c.record("file.fchroot_bad_fd", nil, syscallError(errno))
	_, _, errno = unix.Syscall(sysFchroot, ^uintptr(0), 1, 0)
	c.record("file.fchroot_invalid_flags", nil, syscallError(errno))
}

func (c checks) xattrsAt(fd uintptr) {
	var empty byte
	key := []byte("user.podkit\x00")
	data := []byte("a\x00b")
	type xattrArgs struct {
		value *byte
		size  uint32
		flags uint32
	}
	attr := func(test string, num uintptr, path *byte, args xattrArgs, size uintptr) {
		n, _, errno := unix.Syscall6(num, fd, uintptr(unsafe.Pointer(path)), unix.AT_EMPTY_PATH, uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&args)), size)
		c.record("xattr."+test, n, syscallError(errno))
	}
	const size = unsafe.Sizeof(xattrArgs{})
	set := xattrArgs{&data[0], uint32(len(data)), unix.XATTR_CREATE}
	attr("short_args", unix.SYS_SETXATTRAT, &empty, set, size-1)
	attr("create", unix.SYS_SETXATTRAT, &empty, set, size)
	attr("duplicate", unix.SYS_SETXATTRAT, &empty, set, size)
	attr("size", unix.SYS_GETXATTRAT, &empty, xattrArgs{}, size)
	attr("null_path", unix.SYS_GETXATTRAT, nil, xattrArgs{}, size)
	var dst [8]byte
	attr("short_buffer", unix.SYS_GETXATTRAT, &empty, xattrArgs{&dst[0], 1, 0}, size)
	attr("read", unix.SYS_GETXATTRAT, &empty, xattrArgs{&dst[0], uint32(len(dst)), 0}, size)
	c.record("xattr.binary_value", bytes.Equal(dst[:len(data)], data), nil)
	var list [4096]byte
	n, _, errno := unix.Syscall6(unix.SYS_LISTXATTRAT, fd, uintptr(unsafe.Pointer(&empty)), unix.AT_EMPTY_PATH, uintptr(unsafe.Pointer(&list)), unsafe.Sizeof(list), 0)
	c.record("xattr.list_contains_key", bytes.Contains(list[:min(n, uintptr(len(list)))], key), syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_REMOVEXATTRAT, fd, uintptr(unsafe.Pointer(&empty)), unix.AT_EMPTY_PATH, uintptr(unsafe.Pointer(&key[0])), 0, 0)
	c.record("xattr.remove", nil, syscallError(errno))
	attr("missing", unix.SYS_GETXATTRAT, &empty, xattrArgs{}, size)
}

func (c checks) fileAttrs(fd uintptr) {
	var empty byte
	var attrs [24]byte
	_, _, errno := unix.Syscall6(unix.SYS_FILE_GETATTR, fd, uintptr(unsafe.Pointer(&empty)), uintptr(unsafe.Pointer(&attrs)), unsafe.Sizeof(attrs), unix.AT_EMPTY_PATH, 0)
	if c.record("file.getattr", nil, syscallError(errno)) {
		_, _, errno = unix.Syscall6(unix.SYS_FILE_SETATTR, fd, uintptr(unsafe.Pointer(&empty)), uintptr(unsafe.Pointer(&attrs)), unsafe.Sizeof(attrs), unix.AT_EMPTY_PATH, 0)
		c.record("file.setattr_unchanged", nil, syscallError(errno))
	}
	for _, call := range []struct {
		name string
		num  uintptr
	}{{"file_getattr", unix.SYS_FILE_GETATTR}, {"file_setattr", unix.SYS_FILE_SETATTR}} {
		_, _, errno := unix.Syscall6(call.num, fd, uintptr(unsafe.Pointer(&empty)), uintptr(unsafe.Pointer(&attrs)), unsafe.Sizeof(attrs)-1, unix.AT_EMPTY_PATH, 0)
		c.record("file."+call.name+"_short", nil, syscallError(errno))
		_, _, errno = unix.Syscall6(call.num, fd, uintptr(unsafe.Pointer(&empty)), 0, uintptr(os.Getpagesize()+1), unix.AT_EMPTY_PATH, 0)
		c.record("file."+call.name+"_oversize", nil, syscallError(errno))
		_, _, errno = unix.Syscall6(call.num, ^uintptr(0), uintptr(unsafe.Pointer(&empty)), uintptr(unsafe.Pointer(&attrs)), unsafe.Sizeof(attrs), unix.AT_EMPTY_PATH, 0)
		c.record("file."+call.name+"_bad_fd", nil, syscallError(errno))
	}
}

func (c checks) mountQueries(fd uintptr) {
	var empty byte
	tree, _, errno := unix.Syscall6(unix.SYS_OPEN_TREE_ATTR, fd, uintptr(unsafe.Pointer(&empty)), unix.AT_EMPTY_PATH|unix.OPEN_TREE_CLOEXEC, 0, 0, 0)
	if c.record("mount.open_tree_attr", nil, syscallError(errno)) {
		defer unix.Close(int(tree))
		flags, err := unix.FcntlInt(tree, unix.F_GETFD, 0)
		c.record("mount.open_tree_cloexec", flags&unix.FD_CLOEXEC != 0, err)
	}
	const statmountByFD, mntBasic = 1, 2
	req := struct {
		size, fd        uint32
		id, param, nsID uint64
	}{size: 32, fd: uint32(fd), param: mntBasic}
	var buf [64]uint64
	_, _, errno = unix.Syscall6(unix.SYS_STATMOUNT, uintptr(unsafe.Pointer(&req)), uintptr(unsafe.Pointer(&buf)), unsafe.Sizeof(buf), statmountByFD, 0, 0)
	if c.record("mount.statmount_by_fd", nil, syscallError(errno)) {
		c.record("mount.statmount_basic", buf[1]&mntBasic != 0 && buf[5] != 0, nil)
	}
	req.fd, req.id, req.param = 0, ^uint64(0), 0
	var id uint64
	n, _, errno := unix.Syscall6(unix.SYS_LISTMOUNT, uintptr(unsafe.Pointer(&req)), uintptr(unsafe.Pointer(&id)), 1, 0, 0, 0)
	c.record("mount.listmount_first", n == 1 && id != 0, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_LISTMOUNT, 0, 0, 1_000_001, 0, 0, 0)
	c.record("mount.listmount_overflow", nil, syscallError(errno))
	ns := [4]uint64{32}
	id = 0
	n, _, errno = unix.Syscall6(unix.SYS_LISTNS, uintptr(unsafe.Pointer(&ns)), uintptr(unsafe.Pointer(&id)), 1, 0, 0, 0)
	c.record("namespace.listns_first", n == 1 && id != 0, syscallError(errno))
	ns[2] = 1
	_, _, errno = unix.Syscall6(unix.SYS_LISTNS, uintptr(unsafe.Pointer(&ns)), uintptr(unsafe.Pointer(&id)), 1, 0, 0, 0)
	c.record("namespace.listns_invalid_type", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_LISTNS, 0, 0, 1_000_001, 0, 0, 0)
	c.record("namespace.listns_overflow", nil, syscallError(errno))
}
