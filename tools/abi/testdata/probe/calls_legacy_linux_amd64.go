package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		for _, call := range []struct {
			name string
			nr   uintptr
		}{
			{"uselib", unix.SYS_USELIB}, {"_sysctl", unix.SYS__SYSCTL},
			{"create_module", unix.SYS_CREATE_MODULE}, {"get_kernel_syms", unix.SYS_GET_KERNEL_SYMS},
			{"query_module", unix.SYS_QUERY_MODULE}, {"getpmsg", unix.SYS_GETPMSG},
			{"putpmsg", unix.SYS_PUTPMSG}, {"afs_syscall", unix.SYS_AFS_SYSCALL},
			{"tuxcall", unix.SYS_TUXCALL}, {"security", unix.SYS_SECURITY},
			{"set_thread_area", unix.SYS_SET_THREAD_AREA}, {"get_thread_area", unix.SYS_GET_THREAD_AREA},
			{"epoll_ctl_old", unix.SYS_EPOLL_CTL_OLD}, {"epoll_wait_old", unix.SYS_EPOLL_WAIT_OLD},
			{"vserver", unix.SYS_VSERVER},
		} {
			c.reserved(call.name, call.nr)
		}
		c.legacyFiles(dir + "/legacy")
		c.legacyDescriptors()
		c.legacySystem()
	})
}

func (c checks) legacyFiles(base string) {
	var pins runtime.Pinner
	defer pins.Unpin()
	str := func(s string) uintptr {
		p, _ := unix.BytePtrFromString(s)
		pins.Pin(p)
		return uintptr(unsafe.Pointer(p))
	}
	d, file := str(base), str(base+"/file")
	moved, missing := str(base+"/moved"), str(base+"/missing")
	link, symlink, fifo := str(base+"/link"), str(base+"/symlink"), str(base+"/fifo")
	empty, target := str(""), str("file")
	c.invoke("mkdir.ok.create", unix.SYS_MKDIR, d, 0700)
	c.invoke("mkdir.error.exists", unix.SYS_MKDIR, d, 0700)
	c.invoke("mkdir.edge.empty", unix.SYS_MKDIR, empty, 0700)
	open := func(key string, nr uintptr, path, flags uintptr) int {
		fd := c.acquire(key, nr, path, flags)
		if fd >= 0 {
			unix.Close(fd)
		}
		return fd
	}
	open("creat.ok.new", unix.SYS_CREAT, file, 0600)
	open("creat.error.directory", unix.SYS_CREAT, d, 0600)
	open("creat.edge.truncate", unix.SYS_CREAT, file, 0000)
	open("open.ok.read", unix.SYS_OPEN, file, unix.O_RDONLY)
	open("open.error.missing", unix.SYS_OPEN, missing, unix.O_RDONLY)
	open("open.edge.non_directory", unix.SYS_OPEN, file, unix.O_DIRECTORY)
	c.invoke("access.ok.read", unix.SYS_ACCESS, file, unix.R_OK)
	c.invoke("access.error.missing", unix.SYS_ACCESS, missing, unix.F_OK)
	c.invoke("access.edge.invalid_mode", unix.SYS_ACCESS, file, 8)
	c.invoke("link.ok.alias", unix.SYS_LINK, file, link)
	c.invoke("link.error.exists", unix.SYS_LINK, file, link)
	c.invoke("link.edge.empty", unix.SYS_LINK, empty, missing)
	c.invoke("symlink.ok.relative", unix.SYS_SYMLINK, target, symlink)
	c.invoke("symlink.error.exists", unix.SYS_SYMLINK, target, symlink)
	c.invoke("symlink.edge.empty", unix.SYS_SYMLINK, empty, missing)
	var out [16]byte
	for _, tc := range []struct {
		key        string
		path, size uintptr
	}{
		{"ok.target", symlink, 16}, {"error.regular", file, 16}, {"edge.truncated", symlink, 1}, {"edge.zero_length", symlink, 0},
	} {
		clear(out[:])
		n, _, errno := unix.Syscall(unix.SYS_READLINK, tc.path, uintptr(unsafe.Pointer(&out)), tc.size)
		c.record("sys.readlink."+tc.key, []any{n, out}, syscallError(errno))
	}
	var stat unix.Stat_t
	for _, tc := range []struct {
		name string
		nr   uintptr
	}{
		{"stat", unix.SYS_STAT}, {"lstat", unix.SYS_LSTAT},
	} {
		_, _, errno := unix.Syscall(tc.nr, symlink, uintptr(unsafe.Pointer(&stat)), 0)
		c.record("sys."+tc.name+".ok.symlink", []any{stat.Mode & unix.S_IFMT, stat.Nlink, stat.Size}, syscallError(errno))
		c.invoke(tc.name+".error.absent", tc.nr, missing, uintptr(unsafe.Pointer(&stat)))
		c.invoke(tc.name+".edge.null_output", tc.nr, file, 0)
	}
	var usage [4]uint64
	c.invoke("ustat.ok.filesystem", unix.SYS_USTAT, uintptr(stat.Dev), uintptr(unsafe.Pointer(&usage)))
	c.invoke("ustat.error.invalid_device", unix.SYS_USTAT, ^uintptr(0), uintptr(unsafe.Pointer(&usage)))
	c.invoke("ustat.edge.null_output", unix.SYS_USTAT, uintptr(stat.Dev), 0)
	c.invoke("chmod.ok.private", unix.SYS_CHMOD, file, 0600)
	c.invoke("chmod.error.missing", unix.SYS_CHMOD, missing, 0600)
	c.invoke("chmod.edge.no_bits", unix.SYS_CHMOD, file, 0)
	c.invoke("chmod.ok.restore", unix.SYS_CHMOD, file, 0600)
	for _, tc := range []struct {
		name string
		nr   uintptr
	}{
		{"chown", unix.SYS_CHOWN}, {"lchown", unix.SYS_LCHOWN},
	} {
		c.invoke(tc.name+".ok.self", tc.nr, symlink, uintptr(unix.Geteuid()), uintptr(unix.Getegid()))
		c.invoke(tc.name+".error.absent", tc.nr, missing, ^uintptr(0), ^uintptr(0))
		c.invoke(tc.name+".edge.unchanged", tc.nr, symlink, ^uintptr(0), ^uintptr(0))
	}
	seconds := [2]int64{13, 17}
	c.invoke("utime.ok.timestamps", unix.SYS_UTIME, file, uintptr(unsafe.Pointer(&seconds)))
	c.invoke("utime.error.absent", unix.SYS_UTIME, missing, 0)
	c.invoke("utime.edge.now", unix.SYS_UTIME, file, 0)
	times := [2]unix.Timeval{{Sec: 2, Usec: 999999}, {Sec: 5, Usec: 3}}
	c.invoke("utimes.ok.timestamps", unix.SYS_UTIMES, file, uintptr(unsafe.Pointer(&times)))
	c.invoke("utimes.error.absent", unix.SYS_UTIMES, missing, 0)
	times[0].Usec = 1e6
	c.invoke("utimes.edge.microseconds", unix.SYS_UTIMES, file, uintptr(unsafe.Pointer(&times)))
	times[0].Usec = 0
	dir := c.acquire("open.ok.directory", unix.SYS_OPEN, d, unix.O_DIRECTORY)
	if dir >= 0 {
		defer unix.Close(dir)
		fd := uintptr(dir)
		c.invoke("futimesat.ok.relative", unix.SYS_FUTIMESAT, fd, target, uintptr(unsafe.Pointer(&times)))
		c.invoke("futimesat.error.bad_fd", unix.SYS_FUTIMESAT, ^uintptr(0), target, 0)
		c.invoke("futimesat.edge.null_path", unix.SYS_FUTIMESAT, fd, 0, uintptr(unsafe.Pointer(&times)))
		var entries [512]byte
		c.invoke("getdents.error.bad_fd", unix.SYS_GETDENTS, ^uintptr(0), uintptr(unsafe.Pointer(&entries)), 512)
		c.invoke("getdents.edge.short", unix.SYS_GETDENTS, fd, uintptr(unsafe.Pointer(&entries)), 1)
		n, _, errno := unix.Syscall(unix.SYS_GETDENTS, fd, uintptr(unsafe.Pointer(&entries)), 512)
		c.record("sys.getdents.ok.directory", n > 0 && n%8 == 0, syscallError(errno))
		c.invoke("getdents.edge.exhausted", unix.SYS_GETDENTS, fd, uintptr(unsafe.Pointer(&entries)), 512)
	}
	c.invoke("mknod.ok.fifo", unix.SYS_MKNOD, fifo, unix.S_IFIFO|0600)
	c.invoke("mknod.error.exists", unix.SYS_MKNOD, fifo, unix.S_IFIFO|0600)
	c.invoke("mknod.edge.directory_type", unix.SYS_MKNOD, missing, unix.S_IFDIR|0700)
	c.invoke("rename.ok.move", unix.SYS_RENAME, file, moved)
	c.invoke("rename.error.absent", unix.SYS_RENAME, file, moved)
	c.invoke("rename.edge.same", unix.SYS_RENAME, moved, moved)
	c.invoke("rmdir.error.nonempty", unix.SYS_RMDIR, d)
	c.invoke("rmdir.edge.file", unix.SYS_RMDIR, moved)
	c.invoke("unlink.error.absent", unix.SYS_UNLINK, file)
	c.invoke("unlink.edge.directory", unix.SYS_UNLINK, d)
	c.invoke("unlink.ok.hard_link", unix.SYS_UNLINK, link)
	c.invoke("unlink.ok.symlink", unix.SYS_UNLINK, symlink)
	c.invoke("unlink.ok.fifo", unix.SYS_UNLINK, fifo)
	c.invoke("unlink.ok.final", unix.SYS_UNLINK, moved)
	c.invoke("rmdir.ok.empty", unix.SYS_RMDIR, d)
}

func (c checks) legacyDescriptors() {
	const bad = ^uintptr(0)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	c.legacyNoFiles()
	var pipe [2]int32
	c.invoke("pipe.error.null", unix.SYS_PIPE, 0)
	if _, errno := c.invoke("pipe.ok.create", unix.SYS_PIPE, uintptr(unsafe.Pointer(&pipe))); errno == 0 {
		defer unix.Close(int(pipe[0]))
		defer unix.Close(int(pipe[1]))
		r, w := uintptr(pipe[0]), uintptr(pipe[1])
		pollfd := unix.PollFd{Fd: pipe[1], Events: unix.POLLOUT}
		n, _, errno := unix.Syscall(unix.SYS_POLL, uintptr(unsafe.Pointer(&pollfd)), 1, 0)
		c.record("sys.poll.ok.pipe", []any{n, pollfd.Revents}, syscallError(errno))
		c.invoke("poll.error.null", unix.SYS_POLL, 0, 1, 0)
		c.invoke("poll.edge.zero", unix.SYS_POLL, 0, 0, 0)
		var tv unix.Timeval
		var set unix.FdSet
		set.Set(int(w))
		n, _, errno = unix.Syscall6(unix.SYS_SELECT, w+1, 0, uintptr(unsafe.Pointer(&set)), 0, uintptr(unsafe.Pointer(&tv)), 0)
		c.record("sys.select.ok.writable", []any{n, set.IsSet(int(w))}, syscallError(errno))
		c.invoke("select.error.negative", unix.SYS_SELECT, bad, 0, 0, 0, uintptr(unsafe.Pointer(&tv)))
		c.invoke("select.edge.zero", unix.SYS_SELECT, 0, 0, 0, 0, uintptr(unsafe.Pointer(&tv)))
		n, _, errno = unix.Syscall(unix.SYS_DUP2, w, w, 0)
		c.record("sys.dup2.edge.same", n == w, syscallError(errno))
		_, _, errno = unix.Syscall(unix.SYS_DUP2, bad, r, 0)
		c.record("sys.dup2.error.bad_source", nil, syscallError(errno))
		n, _, errno = unix.Syscall(unix.SYS_DUP2, w, r, 0)
		c.record("sys.dup2.ok.replace", n == r, syscallError(errno))
	}

	for _, tt := range []struct {
		key string
		arg uintptr
	}{
		{"ok.create", 0}, {"edge.ignored_argument", bad},
	} {
		fd := c.acquire("inotify_init."+tt.key, unix.SYS_INOTIFY_INIT, tt.arg)
		if fd >= 0 {
			c.fdFlags("legacy.inotify."+tt.key, fd)
			unix.Close(fd)
		}
	}
	for _, tt := range []struct {
		key string
		arg uintptr
	}{
		{"ok.initial", 13}, {"edge.uint32_max", bad},
	} {
		fd := c.acquire("eventfd."+tt.key, unix.SYS_EVENTFD, tt.arg)
		if fd >= 0 {
			var data uint64
			n, _, errno := unix.Syscall(unix.SYS_READ, uintptr(fd), uintptr(unsafe.Pointer(&data)), 8)
			c.record("legacy.eventfd."+tt.key, []any{n, data}, syscallError(errno))
			unix.Close(fd)
		}
	}

	var mask uint64
	c.acquire("signalfd.error.short_mask", unix.SYS_SIGNALFD, bad, uintptr(unsafe.Pointer(&mask)), 4)
	if fd := c.acquire("signalfd.ok.create", unix.SYS_SIGNALFD, bad, uintptr(unsafe.Pointer(&mask)), 8); fd >= 0 {
		mask = ^uint64(0)
		n, _, errno := unix.Syscall(unix.SYS_SIGNALFD, uintptr(fd), uintptr(unsafe.Pointer(&mask)), 8)
		c.record("sys.signalfd.edge.full_mask", int(n) == fd, syscallError(errno))
		unix.Close(fd)
	}
	c.acquire("epoll_create.error.negative", unix.SYS_EPOLL_CREATE, bad)
	c.acquire("epoll_create.edge.zero", unix.SYS_EPOLL_CREATE, 0)
	if fd := c.acquire("epoll_create.ok.create", unix.SYS_EPOLL_CREATE, 1); fd >= 0 {
		defer unix.Close(fd)
		var event unix.EpollEvent
		c.invoke("epoll_wait.error.bad_fd", unix.SYS_EPOLL_WAIT, bad, uintptr(unsafe.Pointer(&event)), 1, 0)
		c.invoke("epoll_wait.edge.zero_events", unix.SYS_EPOLL_WAIT, uintptr(fd), uintptr(unsafe.Pointer(&event)), 0, 0)
		c.invoke("epoll_wait.ok.empty", unix.SYS_EPOLL_WAIT, uintptr(fd), uintptr(unsafe.Pointer(&event)), 1, 0)
	}
}

func (c checks) legacyNoFiles() {
	var old unix.Rlimit
	if !c.record("legacy.get_limit", nil, unix.Prlimit(0, unix.RLIMIT_NOFILE, nil, &old)) {
		return
	}
	limited := unix.Rlimit{Max: old.Max}
	if !c.record("legacy.set_limit", nil, unix.Prlimit(0, unix.RLIMIT_NOFILE, &limited, nil)) {
		return
	}
	defer func() { c.record("legacy.restore_limit", nil, unix.Prlimit(0, unix.RLIMIT_NOFILE, &old, nil)) }()
	for _, tt := range []struct {
		key string
		nr  uintptr
	}{{"inotify_init", unix.SYS_INOTIFY_INIT}, {"eventfd", unix.SYS_EVENTFD}} {
		fd := c.acquire(tt.key+".error.fd_limit", tt.nr)
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	var pipe [2]int32
	if _, errno := c.invoke("pipe.edge.fd_limit", unix.SYS_PIPE, uintptr(unsafe.Pointer(&pipe))); errno == 0 {
		unix.Close(int(pipe[0]))
		unix.Close(int(pipe[1]))
	}
}

func (c checks) legacySystem() {
	const bad = ^uintptr(0)
	c.evidence("arch_prctl", "ok", "x86.fs_present")
	c.evidence("arch_prctl", "error", "x86.gs_null")
	c.evidence("arch_prctl", "edge", "x86.get_cpuid")
	c.evidence("modify_ldt", "ok", "x86.modify_ldt.read_default")
	c.invoke("modify_ldt.edge.zero_size", unix.SYS_MODIFY_LDT, 2, 0, 0)
	// x86-64 zero-extends the signed 32-bit result of modify_ldt.
	raw, _, errno := unix.Syscall(unix.SYS_MODIFY_LDT, 1, 0, 15)
	c.record("legacy.ldt.invalid_size_raw", raw, syscallError(errno))
	if errno == 0 && int32(raw) < 0 {
		errno = unix.Errno(-int32(raw))
	}
	c.record("sys.modify_ldt.error.invalid_size", nil, syscallError(errno))
	c.invoke("iopl.ok.zero", unix.SYS_IOPL, 0)
	c.invoke("iopl.error.invalid", unix.SYS_IOPL, 4)
	c.invoke("iopl.edge.argument_width", unix.SYS_IOPL, 1<<32)
	c.invoke("ioperm.ok.disable", unix.SYS_IOPERM, 0, 1, 0)
	c.invoke("ioperm.error.empty", unix.SYS_IOPERM, 0, 0, 0)
	c.invoke("ioperm.edge.last_port", unix.SYS_IOPERM, 65535, 1, 0)
	c.invoke("uprobe.error.outside_trampoline", unix.SYS_UPROBE)
	c.invoke("uprobe.edge.invalid_argument", unix.SYS_UPROBE, bad)
	group, err := unix.Getpgid(0)
	n, _, errno := unix.Syscall(unix.SYS_GETPGRP, 0, 0, 0)
	c.record("sys.getpgrp.ok.current", err == nil && int(n) == group, syscallError(errno))
	n, _, errno = unix.Syscall(unix.SYS_GETPGRP, bad, bad, bad)
	c.record("sys.getpgrp.edge.ignored_arguments", err == nil && int(n) == group, syscallError(errno))
	var seconds int64
	n, _, errno = unix.Syscall(unix.SYS_TIME, uintptr(unsafe.Pointer(&seconds)), 0, 0)
	c.record("sys.time.ok.copy", int64(n) == seconds, syscallError(errno))
	c.invoke("time.error.invalid_pointer", unix.SYS_TIME, 1)
	n, _, errno = unix.Syscall(unix.SYS_TIME, 0, 0, 0)
	c.record("sys.time.edge.null", int64(n) >= seconds, syscallError(errno))
	c.invoke("alarm.ok.schedule", unix.SYS_ALARM, 60)
	left, _, errno := unix.Syscall(unix.SYS_ALARM, 0, 0, 0)
	c.record("sys.alarm.edge.cancel", left > 0 && left <= 60, syscallError(errno))
	c.invoke("alarm.edge.not_pending", unix.SYS_ALARM, 0)
	fs, _ := unix.BytePtrFromString("tmpfs")
	index, _, errno := unix.Syscall(unix.SYS_SYSFS, 1, uintptr(unsafe.Pointer(fs)), 0)
	if c.record("sys.sysfs.ok.lookup", nil, syscallError(errno)) {
		var buf [256]byte
		_, _, errno = unix.Syscall(unix.SYS_SYSFS, 2, index, uintptr(unsafe.Pointer(&buf)))
		c.record("sys.sysfs.ok.name", unix.ByteSliceToString(buf[:]), syscallError(errno))
	}
	c.invoke("sysfs.error.unknown_action", unix.SYS_SYSFS, 0)
	c.invoke("sysfs.edge.null_name", unix.SYS_SYSFS, 1, 0)
}
