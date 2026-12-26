package main

import (
	"encoding/binary"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c checks) descriptorABI() {
	c.eventFD()
	c.timerFD()
	c.signalFD()
	c.pipeFlags()
	c.pidFD()
}

func (c checks) fdFlags(key string, fd int) {
	status, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	c.record(key+".status", status, err)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	c.record(key+".cloexec", flags&unix.FD_CLOEXEC != 0, err)
}

func (c checks) invalidFD(key string, fd int, err error) {
	if c.record(key, nil, err) {
		unix.Close(fd)
	}
}

func (c checks) eventFD() {
	fd, err := unix.Eventfd(0, 4)
	c.invalidFD("eventfd.invalid_flags", fd, err)
	fd, err = unix.Eventfd(2, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC|unix.EFD_SEMAPHORE)
	if !c.record("eventfd.create", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.fdFlags("eventfd", fd)
	var buf [16]byte
	read := func(name string, size int) {
		n, err := unix.Read(fd, buf[:size])
		if c.record("eventfd."+name, n, err) {
			c.record("eventfd."+name+"_value", binary.LittleEndian.Uint64(buf[:]), nil)
		}
	}
	read("short_read", 7)
	read("first", 16)
	read("second", 8)
	read("empty", 8)
	write := func(name string, value uint64, size int) {
		binary.LittleEndian.PutUint64(buf[:], value)
		n, err := unix.Write(fd, buf[:size])
		c.record("eventfd."+name, n, err)
	}
	write("oversize_write", 1, 16)
	write("invalid_value", ^uint64(0), 8)
	write("max_value", ^uint64(1), 8)
	write("overflow", 1, 8)
}

func (c checks) timerFD() {
	fd, err := unix.TimerfdCreate(unix.CLOCK_PROCESS_CPUTIME_ID, 0)
	c.invalidFD("timerfd.invalid_clock", fd, err)
	fd, err = unix.TimerfdCreate(unix.CLOCK_MONOTONIC, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if !c.record("timerfd.create", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.fdFlags("timerfd", fd)
	var old unix.ItimerSpec
	spec := unix.ItimerSpec{Interval: unix.Timespec{Sec: 7}, Value: unix.Timespec{Nsec: 1_000_000_000}}
	c.record("timerfd.invalid_nsec", nil, unix.TimerfdSettime(fd, 0, &spec, nil))
	spec.Value = unix.Timespec{}
	c.record("timerfd.invalid_flags", nil, unix.TimerfdSettime(fd, 4, &spec, nil))
	c.record("timerfd.disarm", nil, unix.TimerfdSettime(fd, 0, &spec, &old))
	c.record("timerfd.initially_zero", old == unix.ItimerSpec{}, nil)
	err = unix.TimerfdGettime(fd, &old)
	c.record("timerfd.disarmed_spec", old == spec, err)
	var buf [8]byte
	n, err := unix.Read(fd, buf[:7])
	c.record("timerfd.short_read", n, err)
	n, err = unix.Read(fd, buf[:])
	c.record("timerfd.empty", n, err)
	n, err = unix.Write(fd, buf[:])
	c.record("timerfd.write", n, err)
}

func (c checks) signalFD() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var mask, old unix.Sigset_t
	mask.Val[0] = 1 << (unix.SIGWINCH - 1)
	if !c.record("signalfd.block", nil, unix.PthreadSigmask(unix.SIG_BLOCK, &mask, &old)) {
		return
	}
	defer unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil)
	fd, err := unix.Signalfd(-1, &mask, unix.SFD_NONBLOCK|unix.SFD_CLOEXEC)
	if !c.record("signalfd.create", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.fdFlags("signalfd", fd)
	newfd, err := unix.Signalfd(fd, &mask, 0)
	c.record("signalfd.update", newfd == fd, err)
	var buf [128]byte
	n, err := unix.Read(fd, buf[:127])
	c.record("signalfd.short_read", n, err)
	n, err = unix.Read(fd, buf[:])
	c.record("signalfd.empty", n, err)
	n, err = unix.Write(fd, buf[:])
	c.record("signalfd.write", n, err)
	c.record("signalfd.queue", nil, unix.Tgkill(unix.Getpid(), unix.Gettid(), unix.SIGWINCH))
	n, err = unix.Read(fd, buf[:])
	if c.record("signalfd.read", n, err) {
		c.record("signalfd.signo", binary.LittleEndian.Uint32(buf[:]), nil)
		c.record("signalfd.sender", binary.LittleEndian.Uint32(buf[12:]) == uint32(unix.Getpid()), nil)
	}
}

func (c checks) pipeFlags() {
	var pipe [2]int
	if c.record("pipe.invalid_flags", nil, unix.Pipe2(pipe[:], unix.O_CREAT)) {
		unix.Close(pipe[0])
		unix.Close(pipe[1])
	}
	if !c.record("pipe.create", nil, unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC)) {
		return
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	c.fdFlags("pipe.reader", pipe[0])
	c.fdFlags("pipe.writer", pipe[1])
	c.epollControl(pipe[0])
	reader := uintptr(pipe[0])
	dup, err := unix.FcntlInt(reader, unix.F_DUPFD_CLOEXEC, 0)
	if c.record("fcntl.dupfd_cloexec", nil, err) {
		defer unix.Close(dup)
		_, err = unix.FcntlInt(uintptr(dup), unix.F_SETFD, 0)
		c.record("fcntl.clear_cloexec", nil, err)
		_, err = unix.FcntlInt(uintptr(dup), unix.F_SETFL, unix.O_CREAT|unix.O_APPEND|unix.O_WRONLY)
		c.record("fcntl.set_status", nil, err)
		c.fdFlags("fcntl.duplicate", dup)
		c.fdFlags("fcntl.original", pipe[0])
	}
	size, err := unix.FcntlInt(reader, unix.F_GETPIPE_SZ, 0)
	c.record("pipe.capacity_page_aligned", size > 0 && size%os.Getpagesize() == 0, err)
	size, err = unix.FcntlInt(reader, unix.F_SETPIPE_SZ, 1)
	c.record("pipe.resize_min", size == os.Getpagesize(), err)
	size, err = unix.FcntlInt(uintptr(pipe[1]), unix.F_GETPIPE_SZ, 0)
	c.record("pipe.shared_capacity", size == os.Getpagesize(), err)
}

func (c checks) epollControl(reader int) {
	ep, err := unix.EpollCreate1(unix.O_NONBLOCK)
	c.invalidFD("epoll.invalid_flags", ep, err)
	ep, err = unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if !c.record("epoll.control_create", nil, err) {
		return
	}
	defer unix.Close(ep)
	c.fdFlags("epoll", ep)
	event := unix.EpollEvent{Events: unix.EPOLLIN}
	c.record("epoll.self", nil, unix.EpollCtl(ep, unix.EPOLL_CTL_ADD, ep, &event))
	c.record("epoll.mod_missing", nil, unix.EpollCtl(ep, unix.EPOLL_CTL_MOD, reader, &event))
	c.record("epoll.del_missing", nil, unix.EpollCtl(ep, unix.EPOLL_CTL_DEL, reader, nil))
	c.record("epoll.register", nil, unix.EpollCtl(ep, unix.EPOLL_CTL_ADD, reader, &event))
	c.record("epoll.duplicate", nil, unix.EpollCtl(ep, unix.EPOLL_CTL_ADD, reader, &event))
	n, err := unix.EpollWait(ep, nil, 0)
	c.record("epoll.zero_events", n, err)
	var timeout unix.Timespec
	var mask uint64
	_, _, errno := unix.Syscall6(unix.SYS_EPOLL_PWAIT2, uintptr(ep), uintptr(unsafe.Pointer(&event)), 1, uintptr(unsafe.Pointer(&timeout)), uintptr(unsafe.Pointer(&mask)), 7)
	c.record("epoll.bad_mask_size", nil, syscallError(errno))
}

func (c checks) pidFD() {
	fd, err := unix.PidfdOpen(0, 0)
	c.invalidFD("pidfd.zero_pid", fd, err)
	fd, err = unix.PidfdOpen(unix.Getpid(), unix.PIDFD_NONBLOCK)
	if !c.record("pidfd.nonblock", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.fdFlags("pidfd", fd)
	c.record("pidfd.thread_probe", nil, unix.PidfdSendSignal(fd, 0, nil, unix.PIDFD_SIGNAL_THREAD))
	c.record("pidfd.mixed_targets", nil, unix.PidfdSendSignal(fd, 0, nil, unix.PIDFD_SIGNAL_THREAD|unix.PIDFD_SIGNAL_THREAD_GROUP))
	dup, err := unix.PidfdGetfd(fd, fd, 1)
	c.invalidFD("pidfd.getfd_flags", dup, err)
	dup, err = unix.PidfdGetfd(fd, fd, 0)
	if c.record("pidfd.getfd_self", nil, err) {
		defer unix.Close(dup)
		c.fdFlags("pidfd.duplicate", dup)
	}
}
