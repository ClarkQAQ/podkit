package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		c.eventCalls(dir)
		c.filePriority()
		c.descriptorCalls(dir)
	})
}

func (c checks) eventCalls(dir string) {
	c.evidence("eventfd2", "ok", "eventfd.create")
	c.evidence("eventfd2", "error", "eventfd.invalid_flags")
	fd, err := unix.Eventfd(1<<32-1, unix.EFD_NONBLOCK)
	if c.record("sys.eventfd2.edge.max_initial", nil, err) {
		var buf [8]byte
		n, e := unix.Read(fd, buf[:])
		c.record("eventfd.max_initial_count", n == 8 && buf == [8]byte{255, 255, 255, 255}, e)
		unix.Close(fd)
	}
	c.evidence("epoll_create1", "ok", "epoll.control_create")
	c.evidence("epoll_create1", "error", "epoll.invalid_flags")
	fd, err = unix.EpollCreate1(0)
	c.invalidFD("sys.epoll_create1.edge.no_flags", fd, err)
	c.evidence("epoll_ctl", "ok", "epoll.register")
	c.evidence("epoll_ctl", "error", "epoll.mod_missing")
	c.evidence("epoll_ctl", "edge", "epoll.self")
	c.evidence("epoll_pwait", "ok", "epoll.ready")
	c.evidence("epoll_pwait", "error", "epoll.zero_events")
	c.evidence("epoll_pwait", "edge", "epoll.oneshot")
	c.evidence("signalfd4", "ok", "signalfd.create")
	c.evidence("signalfd4", "edge", "signalfd.update")
	fd, err = unix.Signalfd(-1, &unix.Sigset_t{}, unix.O_APPEND)
	c.invalidFD("sys.signalfd4.error.flags", fd, err)
	c.evidence("timerfd_create", "ok", "timerfd.create")
	c.evidence("timerfd_create", "error", "timerfd.invalid_clock")
	fd, err = unix.TimerfdCreate(unix.CLOCK_REALTIME, 0)
	c.invalidFD("sys.timerfd_create.edge.realtime", fd, err)
	c.evidence("timerfd_settime", "ok", "timerfd.disarm")
	c.evidence("timerfd_settime", "error", "timerfd.invalid_flags")
	c.evidence("timerfd_settime", "edge", "timerfd.invalid_nsec")
	c.evidence("timerfd_gettime", "ok", "timerfd.disarmed_spec")
	c.record("sys.timerfd_gettime.error.bad_fd", nil, unix.TimerfdGettime(-1, &unix.ItimerSpec{}))
	fd, err = unix.InotifyInit1(unix.O_APPEND)
	c.invalidFD("sys.inotify_init1.error.flags", fd, err)
	fd, err = unix.InotifyInit1(0)
	c.invalidFD("sys.inotify_init1.edge.no_flags", fd, err)
	fd, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if !c.record("sys.inotify_init1.ok.nonblock", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.record("sys.timerfd_gettime.edge.other_fd", nil, unix.TimerfdGettime(fd, &unix.ItimerSpec{}))
	_, err = unix.InotifyAddWatch(fd, dir, 0)
	c.record("sys.inotify_add_watch.error.no_events", nil, err)
	wd, err := unix.InotifyAddWatch(fd, dir, unix.IN_CREATE)
	if c.record("sys.inotify_add_watch.ok.create", wd > 0, err) {
		wd2, err := unix.InotifyAddWatch(fd, dir, unix.IN_MASK_ADD|unix.IN_DELETE)
		c.record("sys.inotify_add_watch.edge.extend", wd2 == wd, err)
		n, err := unix.InotifyRmWatch(fd, uint32(wd))
		c.record("sys.inotify_rm_watch.ok.remove", n, err)
		n, err = unix.InotifyRmWatch(fd, uint32(wd))
		c.record("sys.inotify_rm_watch.error.removed", n, err)
		n, err = unix.InotifyRmWatch(fd, ^uint32(0))
		c.record("sys.inotify_rm_watch.edge.negative", n, err)
	}
}

func (c checks) filePriority() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	prev, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, 1, 0, 0)
	c.record("files.ioprio_initial", nil, syscallError(errno))
	if errno != 0 {
		return
	}
	defer unix.Syscall(unix.SYS_IOPRIO_SET, 1, 0, prev)
	c.invoke("ioprio_set.ok.best_effort", unix.SYS_IOPRIO_SET, 1, 0, 2<<13|4)
	c.invoke("ioprio_get.ok.self", unix.SYS_IOPRIO_GET, 1)
	c.invoke("ioprio_set.error.scope", unix.SYS_IOPRIO_SET)
	c.invoke("ioprio_get.error.scope", unix.SYS_IOPRIO_GET)
	c.invoke("ioprio_set.edge.hint", unix.SYS_IOPRIO_SET, 1, 0, 2<<13|8)
	c.invoke("ioprio_get.edge.hint", unix.SYS_IOPRIO_GET, 1)
	c.invoke("ioprio_set.edge.realtime", unix.SYS_IOPRIO_SET, 1, 0, 1<<13)
	c.invoke("ioprio_get.edge.negative", unix.SYS_IOPRIO_GET, 1, ^uintptr(0))
}

func (c checks) descriptorCalls(dir string) {
	fd, err := unix.Open(dir+"/descriptor", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if !c.record("files.open_descriptor", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.evidence("close", "error", "errno.close_bad_fd")
	c.evidence("fcntl", "ok", "file.cloexec")
	_, err = unix.FcntlInt(uintptr(fd), -1, 0)
	c.record("sys.fcntl.error.command", nil, err)
	_, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD, -1)
	c.record("sys.fcntl.edge.negative_min", nil, err)
	dup, err := unix.Dup(-1)
	c.invalidFD("sys.dup.error.bad_fd", dup, err)
	dup, err = unix.Dup(fd)
	if c.record("sys.dup.ok.copy", dup != fd, err) {
		flags, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0)
		c.record("files.dup_clears_cloexec", flags, err)
		c.record("sys.dup3.ok.replace", nil, unix.Dup3(fd, dup, unix.O_CLOEXEC))
		c.record("sys.dup3.error.flags", nil, unix.Dup3(fd, dup, unix.O_NONBLOCK))
		c.record("sys.dup3.edge.same", nil, unix.Dup3(fd, fd, 0))
		flags, err = unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0)
		c.record("files.dup3_flags_preserved", flags, err)
		c.record("sys.dup3.edge.same_invalid", nil, unix.Dup3(-1, -1, 0))
		c.record("sys.close.ok.copy", nil, unix.Close(dup))
		c.record("sys.close.edge.repeat", nil, unix.Close(dup))
	}
	p, err := unix.Open(dir, unix.O_PATH, 0)
	if c.record("files.path_descriptor", nil, err) {
		dup, err = unix.Dup(p)
		c.invalidFD("sys.dup.edge.path_fd", dup, err)
		unix.Close(p)
	}
	c.record("sys.flock.ok.exclusive", nil, unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
	c.record("sys.flock.error.mode", nil, unix.Flock(fd, 0))
	c.record("sys.flock.edge.downgrade", nil, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB))
	c.record("files.unlock", nil, unix.Flock(fd, unix.LOCK_UN))
	c.evidence("pipe2", "ok", "pipe.create")
	c.evidence("pipe2", "error", "pipe.invalid_flags")
	c.invoke("pipe2.edge.null", unix.SYS_PIPE2)
	var pipe [2]int
	if !c.record("files.nonblocking_pipe", nil, unix.Pipe2(pipe[:], unix.O_NONBLOCK)) {
		return
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	n, err := unix.Write(pipe[1], []byte("abc"))
	c.record("sys.write.ok.pipe", n, err)
	n, err = unix.IoctlGetInt(pipe[0], unix.TIOCINQ)
	c.record("sys.ioctl.ok.pipe_available", n, err)
	_, err = unix.IoctlGetInt(-1, unix.TIOCINQ)
	c.record("sys.ioctl.error.bad_fd", nil, err)
	c.invoke("ioctl.edge.null", unix.SYS_IOCTL, uintptr(pipe[0]), unix.TIOCINQ)
	var set unix.FdSet
	set.Set(pipe[0])
	n, err = unix.Pselect(pipe[0]+1, &set, nil, nil, &unix.Timespec{}, nil)
	c.record("sys.pselect6.ok.ready", n == 1 && set.IsSet(pipe[0]), err)
	n, err = unix.Pselect(-1, nil, nil, nil, &unix.Timespec{}, nil)
	c.record("sys.pselect6.error.negative", n, err)
	n, err = unix.Pselect(0, nil, nil, nil, &unix.Timespec{}, nil)
	c.record("sys.pselect6.edge.empty", n, err)
	poll := []unix.PollFd{{Fd: int32(pipe[0]), Events: unix.POLLIN}}
	n, err = unix.Ppoll(poll, &unix.Timespec{}, nil)
	c.record("sys.ppoll.ok.ready", n == 1 && poll[0].Revents == unix.POLLIN, err)
	n, err = unix.Ppoll(nil, &unix.Timespec{Nsec: -1}, nil)
	c.record("sys.ppoll.error.negative", n, err)
	poll[0].Fd = -1
	n, err = unix.Ppoll(poll, &unix.Timespec{}, nil)
	c.record("sys.ppoll.edge.ignore", n == 0 && poll[0].Revents == 0, err)
	var zero unix.Timespec
	mask := struct {
		set  *uint64
		size uintptr
	}{new(uint64), 7}
	c.invoke("ppoll.edge.bad_mask", unix.SYS_PPOLL, 0, 0, uintptr(unsafe.Pointer(&zero)), uintptr(unsafe.Pointer(mask.set)), mask.size)
	c.invoke("pselect6.edge.bad_mask", unix.SYS_PSELECT6, 0, 0, 0, 0, uintptr(unsafe.Pointer(&zero)), uintptr(unsafe.Pointer(&mask)))
	c.invoke("ppoll.edge.bad_timeout", unix.SYS_PPOLL, 0, 0, 1)
	c.invoke("pselect6.edge.bad_timeout", unix.SYS_PSELECT6, 0, 0, 0, 0, 1)
	c.invoke("ppoll.error.excess_fds", unix.SYS_PPOLL, 0, 1<<30, uintptr(unsafe.Pointer(&zero)))
	var buf [8]byte
	n, err = unix.Read(pipe[0], buf[:])
	c.record("sys.read.ok.pipe", string(buf[:max(0, n)]), err)
	c.evidence("read", "error", "splice.input_drained")
	n, err = unix.Read(pipe[0], nil)
	c.record("sys.read.edge.zero", n, err)
	n, err = unix.Write(pipe[0], buf[:1])
	c.record("sys.write.error.read_only", n, err)
	n, err = unix.Write(pipe[1], nil)
	c.record("sys.write.edge.zero", n, err)
	c.transferCalls(fd, pipe)
	c.directoryEntries(dir, fd)
}

func (c checks) directoryEntries(dir string, fd int) {
	d, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if !c.record("files.dirents", nil, err) {
		return
	}
	defer unix.Close(d)
	var buf [4096]byte
	n, err := unix.Getdents(fd, buf[:])
	c.record("sys.getdents64.error.regular", n, err)
	n, err = unix.Getdents(d, buf[:1])
	c.record("sys.getdents64.edge.short", n, err)
	n, err = unix.Getdents(d, buf[:])
	_, _, names := unix.ParseDirent(buf[:max(n, 0)], -1, nil)
	found := false
	for _, name := range names {
		if name == "descriptor" {
			found = true
		}
	}
	c.record("sys.getdents64.ok.contains", found, err)
}

func (c checks) transferCalls(fd int, p [2]int) {
	buf := make([]byte, 6)
	vec := [][]byte{buf[:2], nil, buf[2:]}
	copy(buf, "abc123")
	n, err := unix.Writev(fd, vec)
	c.record("sys.writev.ok.scatter", n, err)
	n, err = unix.Writev(p[0], vec)
	c.record("sys.writev.error.read_end", n, err)
	n, err = unix.Writev(fd, nil)
	c.record("sys.writev.edge.empty", n, err)
	pos, err := unix.Seek(p[0], 0, unix.SEEK_SET)
	c.record("sys.lseek.error.pipe", pos, err)
	pos, err = unix.Seek(fd, 0, unix.SEEK_END)
	c.record("sys.lseek.edge.end", pos, err)
	pos, err = unix.Seek(fd, 0, unix.SEEK_SET)
	c.record("sys.lseek.ok.rewind", pos, err)
	clear(buf)
	n, err = unix.Readv(fd, vec)
	c.record("sys.readv.ok.gather", string(buf[:max(0, n)]), err)
	n, err = unix.Readv(p[1], vec)
	c.record("sys.readv.error.write_end", n, err)
	n, err = unix.Readv(fd, nil)
	c.record("sys.readv.edge.empty", n, err)
	c.evidence("pwrite64", "ok", "file.pwrite")
	c.evidence("pread64", "ok", "file.pread_unlinked")
	n, err = unix.Pwrite(fd, buf, -1)
	c.record("sys.pwrite64.error.negative", n, err)
	n, err = unix.Pread(fd, buf, -1)
	c.record("sys.pread64.error.negative", n, err)
	n, err = unix.Pwrite(fd, nil, 1<<33)
	c.record("sys.pwrite64.edge.empty_high_offset", n, err)
	n, err = unix.Pread(fd, buf, 1<<33)
	c.record("sys.pread64.edge.high_offset", n, err)
	copy(buf, "DEFGHI")
	n, err = unix.Pwritev(fd, vec, 2)
	c.record("sys.pwritev.ok.offset", n, err)
	n, err = unix.Pwritev(fd, vec, -1)
	c.record("sys.pwritev.error.negative", n, err)
	n, err = unix.Pwritev(fd, nil, 0)
	c.record("sys.pwritev.edge.empty", n, err)
	clear(buf)
	n, err = unix.Preadv(fd, vec, 1)
	c.record("sys.preadv.ok.offset", string(buf[:max(0, n)]), err)
	n, err = unix.Preadv(fd, vec, -1)
	c.record("sys.preadv.error.negative", n, err)
	n, err = unix.Preadv(fd, vec, 7)
	c.record("sys.preadv.edge.short", n, err)
	offset := int64(1)
	n, err = unix.Sendfile(p[1], fd, &offset, 3)
	c.record("sys.sendfile.ok.offset", []int64{int64(n), offset}, err)
	n, err = unix.Sendfile(p[1], -1, nil, 3)
	c.record("sys.sendfile.error.bad_fd", n, err)
	offset = 8
	n, err = unix.Sendfile(p[1], fd, &offset, 3)
	c.record("sys.sendfile.edge.eof", n, err)
	c.evidence("vmsplice", "ok", "splice.vmsplice")
	c.evidence("tee", "ok", "splice.tee")
	c.evidence("splice", "ok", "splice.move")
	n, err = unix.Vmsplice(p[1], nil, 1<<31)
	c.record("sys.vmsplice.error.flags", n, err)
	n, err = unix.Vmsplice(p[1], nil, 0)
	c.record("sys.vmsplice.edge.empty", n, err)
	n, err = unix.Vmsplice(fd, nil, 0)
	c.record("sys.vmsplice.edge.empty_regular", n, err)
	n, err = unix.Vmsplice(-1, nil, 16)
	c.record("sys.vmsplice.error.flags_and_fd", n, err)
	count, err := unix.Tee(p[0], p[1], 1, unix.SPLICE_F_NONBLOCK)
	c.record("sys.tee.error.same", count, err)
	count, err = unix.Tee(p[0], p[1], 0, unix.SPLICE_F_NONBLOCK)
	c.record("sys.tee.edge.zero", count, err)
	count, err = unix.Splice(p[0], &offset, fd, nil, 1, unix.SPLICE_F_NONBLOCK)
	c.record("sys.splice.error.pipe_offset", count, err)
	count, err = unix.Splice(p[0], nil, fd, nil, 0, unix.SPLICE_F_NONBLOCK)
	c.record("sys.splice.edge.zero", count, err)
	count, err = unix.Splice(-1, nil, -1, nil, 0, 16)
	c.record("sys.splice.edge.zero_invalid", count, err)
	count, err = unix.Splice(-1, nil, -1, nil, 1, 16)
	c.record("sys.splice.error.flags_and_fd", count, err)
	count, err = unix.Tee(-1, -1, 0, 16)
	c.record("sys.tee.error.flags_and_fd", count, err)
}
