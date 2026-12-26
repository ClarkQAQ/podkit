package main

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// Invalid inputs exercise syscall-specific validation before effects such
// as creating a process, changing the mount tree or attaching a file.
func (c checks) validation() {
	const badFD = ^uintptr(0)
	for _, tc := range []struct {
		key                    string
		nr, a1, a2, a3, a4, a5 uintptr
	}{
		{"clone.short", unix.SYS_CLONE3, 0, 63, 0, 0, 0},
		{"clone.null", unix.SYS_CLONE3, 0, 88, 0, 0, 0},
		{"clone.oversize", unix.SYS_CLONE3, 0, 4097, 0, 0, 0},
		{"io_uring.bad_enter", unix.SYS_IO_URING_ENTER, badFD, 0, 0, 0, 0},
		{"io_uring.bad_register", unix.SYS_IO_URING_REGISTER, badFD, 0, 0, 0, 0},
		{"mount.open_tree_flags", unix.SYS_OPEN_TREE, badFD, 0, 1 << 31, 0, 0},
		{"mount.move_flags", unix.SYS_MOVE_MOUNT, badFD, 0, badFD, 0, 1 << 31},
		{"mount.fsopen_flags", unix.SYS_FSOPEN, 0, 1 << 31, 0, 0, 0},
		{"mount.fsconfig_bad_fd", unix.SYS_FSCONFIG, badFD, unix.FSCONFIG_CMD_CREATE, 0, 0, 0},
		{"mount.fsmount_flags", unix.SYS_FSMOUNT, badFD, 1 << 31, 0, 0, 0},
		{"mount.fspick_flags", unix.SYS_FSPICK, badFD, 0, 1 << 31, 0, 0},
		{"mount.setattr_flags", unix.SYS_MOUNT_SETATTR, badFD, 0, 1 << 31, 0, 0},
		{"mount.quota_bad_fd", unix.SYS_QUOTACTL_FD, badFD, 0x80000100, 0, 0, 0},
		{"process.madvise_bad_fd", unix.SYS_PROCESS_MADVISE, badFD, 0, 0, 0, 0},
		{"process.madvise_bad_flags", unix.SYS_PROCESS_MADVISE, badFD, 0, 0, 0, 1},
		{"process.mrelease_bad_fd", unix.SYS_PROCESS_MRELEASE, badFD, 0, 0, 0, 0},
		{"process.mrelease_bad_flags", unix.SYS_PROCESS_MRELEASE, badFD, 1, 0, 0, 0},
	} {
		n, _, errno := unix.Syscall6(tc.nr, tc.a1, tc.a2, tc.a3, tc.a4, tc.a5, 0)
		c.record(tc.key, n, syscallError(errno))
	}

	pid, err := unix.PidfdOpen(unix.Getpid(), 0)
	if c.record("process.open_self", nil, err) {
		defer unix.Close(pid)
		n, _, errno := unix.Syscall6(unix.SYS_PROCESS_MADVISE, uintptr(pid), 0, 0, unix.MADV_NORMAL, 0, 0)
		c.record("process.madvise_empty", n, syscallError(errno))
		n, _, errno = unix.Syscall(unix.SYS_PROCESS_MRELEASE, uintptr(pid), 0, 0)
		c.record("process.mrelease_self", n, syscallError(errno))
	}

	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if c.record("file.open_root", nil, err) {
		defer unix.Close(root)
		_, _, errno := unix.Syscall(472, uintptr(root), 0, 0)
		c.record("file.fchroot_root", nil, syscallError(errno))
	}
	c.ringQuery()
	var params [30]uint32
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 3, uintptr(unsafe.Pointer(&params)), 0)
	if c.record("io_uring.setup", nil, syscallError(errno)) {
		defer unix.Close(int(fd))
		c.record("io_uring.entries", params[:2], nil)
		n, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, fd, 0, 0, 0, 0, 0)
		c.record("io_uring.enter_empty", n, syscallError(errno))
		n, _, errno = unix.Syscall6(unix.SYS_IO_URING_ENTER, fd, 0, 0, 1<<31, 0, 0)
		c.record("io_uring.enter_flags", n, syscallError(errno))
		table := [2]int32{-1, -1}
		n, _, errno = unix.Syscall6(unix.SYS_IO_URING_REGISTER, fd, 2, uintptr(unsafe.Pointer(&table)), 2, 0, 0)
		c.record("io_uring.register_sparse", n, syscallError(errno))
		for _, name := range []string{"unregister", "unregister_again"} {
			n, _, errno = unix.Syscall6(unix.SYS_IO_URING_REGISTER, fd, 3, 0, 0, 0, 0)
			c.record("io_uring."+name, n, syscallError(errno))
		}
	}
}

func (c checks) ringQuery() {
	const query = 35
	type header struct {
		next     *header
		data     unsafe.Pointer
		op, size uint32
		result   int32
		reserved [3]uint32
	}
	var ops [8]uint64
	var layout [3]uint64
	var invalid uint64 = 1
	bad := header{data: unsafe.Pointer(&invalid), op: ^uint32(0), size: 8}
	scq := header{next: &bad, data: unsafe.Pointer(&layout), op: 2, size: 24}
	head := header{next: &scq, data: unsafe.Pointer(&ops), size: 64}
	_, _, errno := unix.Syscall6(unix.SYS_IO_URING_REGISTER, ^uintptr(0), query, uintptr(unsafe.Pointer(&head)), 0, 0, 0)
	if c.record("io_uring.query", nil, syscallError(errno)) {
		c.record("io_uring.query_result", head.result, nil)
		c.record("io_uring.query_size", head.size, nil)
		c.record("io_uring.query_requests", uint32(ops[0]), nil)
		c.record("io_uring.query_registers", ops[0]>>32, nil)
		c.record("io_uring.query_single_mmap", ops[1]&1 != 0, nil)
		c.record("io_uring.query_scq", scq.result, nil)
		c.record("io_uring.query_scq_size", scq.size, nil)
		c.record("io_uring.query_scq_aligned", layout[1] != 0 && layout[0]%layout[1] == 0, nil)
		c.record("io_uring.query_bad_op", bad.result, nil)
		c.record("io_uring.query_bad_size", bad.size, nil)
		c.record("io_uring.query_bad_data", invalid, nil)
	}
	head.size = 4097
	_, _, errno = unix.Syscall6(unix.SYS_IO_URING_REGISTER, ^uintptr(0), query, uintptr(unsafe.Pointer(&head)), 0, 0, 0)
	c.record("io_uring.query_oversize", nil, syscallError(errno))
}
