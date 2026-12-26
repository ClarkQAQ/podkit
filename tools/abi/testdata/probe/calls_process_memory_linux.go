package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, _ string) { c.processMemory(false) })
	registerMountSuite(func(c checks, _ string) { c.processMemory(true) })
}

func (c checks) processMemory(privileged bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	scope := "ordinary"
	if privileged {
		scope = "privileged"
	}
	key := "process_memory." + scope + "."
	page, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if !c.record(key+"map", nil, err) {
		return
	}
	defer unix.Munmap(page)
	page[0] = 1
	vec := [2]uintptr{uintptr(unsafe.Pointer(&page[0])), uintptr(len(page))}
	if !privileged {
		c.localAdvice(vec)
		c.threadPIDFD()
	}

	// The stopped child inherits the mapping but has its own mm.
	pid, e := spawnProbe(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, [6]uintptr{unix.SYS_EXIT_GROUP, 0, 1})
	if !c.record(key+"clone", nil, syscallError(e)) {
		return
	}
	status, err := waitChild(pid)
	if !c.record(key+"trace", status.Stopped(), err) || !status.Stopped() {
		return
	}
	defer func() {
		if unix.PtraceCont(int(pid), 0) != nil {
			unix.Kill(int(pid), unix.SIGKILL)
		}
		status, err := waitChild(pid)
		c.record(key+"exit", status.ExitStatus(), err)
	}()
	child, err := unix.PidfdOpen(int(pid), 0)
	if !c.record(key+"pidfd", nil, err) {
		return
	}
	defer unix.Close(child)
	remote := func(name string, advice, n uintptr) {
		c.invoke("process_madvise."+name+"_"+scope, unix.SYS_PROCESS_MADVISE,
			uintptr(child), uintptr(unsafe.Pointer(&vec)), n, advice)
	}
	remote("error.remote_discard", unix.MADV_DONTNEED, 1)
	remote("error.remote_empty_normal", unix.MADV_NORMAL, 0)
	remote("edge.remote_empty_collapse", unix.MADV_COLLAPSE, 0)
	if !privileged {
		remote("error.remote_willneed", unix.MADV_WILLNEED, 1)
		remote("error.remote_cold", unix.MADV_COLD, 1)
		remote("error.remote_pageout", unix.MADV_PAGEOUT, 1)
		return
	}
	remote("ok.remote_willneed", unix.MADV_WILLNEED, 1)
	remote("ok.remote_cold", unix.MADV_COLD, 1)
	remote("ok.remote_pageout", unix.MADV_PAGEOUT, 1)
	var caps [2]unix.CapUserData
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if !c.record(key+"capget", nil, unix.Capget(&hdr, &caps[0])) {
		return
	}
	reduced := caps
	reduced[0].Effective &^= 1 << unix.CAP_SYS_ADMIN
	if c.record(key+"drop_admin", nil, unix.Capset(&hdr, &reduced[0])) {
		// The child's permitted caps now exceed the caller's effective caps.
		remote("error.access_before_behavior", unix.MADV_NORMAL, 0)
		remote("error.access_before_nice", unix.MADV_WILLNEED, 1)
		c.record(key+"restore_admin", nil, unix.Capset(&hdr, &caps[0]))
	}
}

func (c checks) threadPIDFD() {
	tid := unix.Gettid()
	if tid == unix.Getpid() {
		other, done := make(chan int), make(chan struct{})
		defer close(done)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			other <- unix.Gettid()
			<-done
		}()
		tid = <-other
	}
	fd, err := unix.PidfdOpen(tid, 0)
	c.invalidFD("sys.pidfd_open.error.nonleader", fd, err)
	fd, err = unix.PidfdOpen(tid, unix.O_EXCL) // PIDFD_THREAD
	if c.record("sys.pidfd_open.ok.nonleader_thread", nil, err) {
		defer unix.Close(fd)
		c.invoke("process_madvise.error.nonleader", unix.SYS_PROCESS_MADVISE, uintptr(fd))
		c.invoke("process_mrelease.error.nonleader", unix.SYS_PROCESS_MRELEASE, uintptr(fd))
	}
}

func (c checks) localAdvice(page [2]uintptr) {
	const (
		thread = ^uintptr(9999)  // PIDFD_SELF_THREAD
		group  = ^uintptr(10000) // PIDFD_SELF_THREAD_GROUP
		bad    = ^uintptr(0)
		high   = 1 << 32
	)
	c.invoke("process_mrelease.error.self_thread", unix.SYS_PROCESS_MRELEASE, thread)
	c.invoke("process_mrelease.error.self_group", unix.SYS_PROCESS_MRELEASE, group)
	c.invoke("process_mrelease.edge.upper_flags", unix.SYS_PROCESS_MRELEASE, bad, high)
	c.invoke("process_madvise.error.flags_before_vector", unix.SYS_PROCESS_MADVISE, bad, 1, 1, 0, 1)
	c.invoke("process_madvise.error.vector_before_fd", unix.SYS_PROCESS_MADVISE, bad, 1, 1)
	c.invoke("process_madvise.error.count_before_fd", unix.SYS_PROCESS_MADVISE, bad, 1, 1025)
	c.invoke("process_madvise.error.fd_before_advice", unix.SYS_PROCESS_MADVISE, bad, 0, 0, bad)
	c.invoke("process_madvise.error.empty_invalid", unix.SYS_PROCESS_MADVISE, thread, 0, 0, bad)
	c.invoke("process_madvise.edge.upper_count", unix.SYS_PROCESS_MADVISE, thread, 1, high)
	c.invoke("process_madvise.ok.self_thread", unix.SYS_PROCESS_MADVISE, thread, uintptr(unsafe.Pointer(&page)), 1)
	c.invoke("process_madvise.ok.self_group", unix.SYS_PROCESS_MADVISE, group, uintptr(unsafe.Pointer(&page)), 1)
	c.invoke("process_madvise.edge.upper_flags", unix.SYS_PROCESS_MADVISE, thread, uintptr(unsafe.Pointer(&page)), 1, 0, high)
	c.invoke("process_madvise.edge.upper_advice", unix.SYS_PROCESS_MADVISE, group, uintptr(unsafe.Pointer(&page)), 1, high|unix.MADV_WILLNEED)
	if fd, err := unix.PidfdOpen(unix.Getpid(), 0); c.record("process_memory.self_pidfd", nil, err) {
		defer unix.Close(fd)
		c.invoke("process_madvise.edge.upper_fd", unix.SYS_PROCESS_MADVISE, high|uintptr(fd), 0, 0)
		c.invoke("process_mrelease.edge.upper_fd", unix.SYS_PROCESS_MRELEASE, high|uintptr(fd))
	}
	vec := [2][2]uintptr{page, {page[0] + 1, 1}}
	call := func(name string, fd, count uintptr) {
		c.invoke("process_madvise."+name, unix.SYS_PROCESS_MADVISE, fd, uintptr(unsafe.Pointer(&vec)), count)
	}
	call("edge.partial_unaligned", thread, 2)
	vec[1] = [2]uintptr{0, 1}
	call("edge.partial_unmapped", group, 2)
	vec[1] = [2]uintptr{bad, 1}
	call("error.access_before_partial", thread, 2)
	vec[0] = [2]uintptr{bad, 0}
	call("error.empty_address", group, 1)
	vec[1] = [2]uintptr{0, bad}
	call("error.length_before_address", thread, 2)
	call("error.length_before_fd", bad, 2)
	vec[0], vec[1] = [2]uintptr{1, 0}, page
	call("edge.empty_unaligned", thread, 1)
	call("edge.leading_unaligned", thread, 2)
	vec[0] = [2]uintptr{}
	call("edge.leading_empty", thread, 2)
	vec[0] = [2]uintptr{page[0], 1<<63 - 1}
	call("edge.single_clamp", bad, 1)
	call("edge.multiple_clamp", bad, 2)
}
