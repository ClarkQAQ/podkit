package main

import (
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		c.systemCalls(dir)
		c.modernEdges(dir)
		c.wakeWaiter("futex_wait", unix.SYS_FUTEX_WAIT)
		c.wakeWaiter("futex_waitv", unix.SYS_FUTEX_WAITV)
	})
}

func (c checks) systemCalls(dir string) {
	const bad = ^uintptr(0)
	pid := uintptr(unix.Getpid())
	c.invoke("kcmp.ok.vm", unix.SYS_KCMP, pid, pid, 1)
	c.invoke("kcmp.error.pid", unix.SYS_KCMP, pid, 1<<30, 0)
	c.invoke("kcmp.edge.fd", unix.SYS_KCMP, pid, pid, 0, bad, bad)
	path, _ := unix.BytePtrFromString(dir + "/absent")
	c.invoke("swapon.error.invalid_flags", unix.SYS_SWAPON, uintptr(unsafe.Pointer(path)), 1<<31)
	c.invoke("swapon.edge.absent", unix.SYS_SWAPON, uintptr(unsafe.Pointer(path)), 0)
	c.invoke("swapoff.error.null", unix.SYS_SWAPOFF, 0)
	c.invoke("swapoff.edge.absent", unix.SYS_SWAPOFF, uintptr(unsafe.Pointer(path)))
	c.invoke("finit_module.error.invalid_flags", unix.SYS_FINIT_MODULE, bad, 0, 1<<31)
	c.invoke("finit_module.edge.bad_fd", unix.SYS_FINIT_MODULE, bad)
	c.invoke("kexec_file_load.error.invalid_flags", unix.SYS_KEXEC_FILE_LOAD, bad, bad, 0, 0, bad)
	c.invoke("kexec_file_load.edge.bad_fd", unix.SYS_KEXEC_FILE_LOAD, bad, bad, 0, 0, 0)
	c.invoke("bpf.error.unknown", unix.SYS_BPF, bad)
	c.invoke("userfaultfd.error.flags", unix.SYS_USERFAULTFD, 3)
	if fd := c.acquire("userfaultfd.edge.kernel_faults", unix.SYS_USERFAULTFD, 0); fd >= 0 {
		unix.Close(fd)
	}
	if fd := c.acquire("memfd_secret.edge.no_flags", unix.SYS_MEMFD_SECRET, 0); fd >= 0 {
		unix.Close(fd)
	}
	c.invoke("map_shadow_stack.edge.zero", unix.SYS_MAP_SHADOW_STACK, 0, 0, 0)
	page := uintptr(unix.Getpagesize())
	stack, _, errno := unix.Syscall(unix.SYS_MAP_SHADOW_STACK, 0, page, 0)
	if c.record("sys.map_shadow_stack.ok.page", stack%page == 0, syscallError(errno)) {
		c.invoke("munmap.ok.shadow_stack", unix.SYS_MUNMAP, stack, page)
	}
	c.invoke("rseq_slice_yield.edge.unregistered", unix.SYS_RSEQ_SLICE_YIELD)
	c.invoke("landlock_create_ruleset.error.flags", unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1<<31)
	c.evidence("landlock_create_ruleset", "edge", "context.landlock.abi")
	c.invoke("landlock_add_rule.edge.badfd", unix.SYS_LANDLOCK_ADD_RULE, bad, 1, 0)
	c.invoke("landlock_restrict_self.edge.badfd", unix.SYS_LANDLOCK_RESTRICT_SELF, bad, 0)
	var size uint32
	c.invoke("lsm_list_modules.error.flags", unix.SYS_LSM_LIST_MODULES, 0, 0, 1)
	c.invoke("lsm_list_modules.edge.query", unix.SYS_LSM_LIST_MODULES, 0, uintptr(unsafe.Pointer(&size)), 0)
	size = 128
	c.invoke("lsm_get_self_attr.edge.single", unix.SYS_LSM_GET_SELF_ATTR, 100, 0, uintptr(unsafe.Pointer(&size)), 1)
	size = 128
	c.invoke("lsm_get_self_attr.ok.query", unix.SYS_LSM_GET_SELF_ATTR, 100, 0, uintptr(unsafe.Pointer(&size)), 0)
	c.invoke("lsm_set_self_attr.edge.short", unix.SYS_LSM_SET_SELF_ATTR, 100, 0, 31)
	c.invoke("futex_requeue.edge.null", unix.SYS_FUTEX_REQUEUE)
	c.invoke("statmount.error.flags", unix.SYS_STATMOUNT, 0, 0, 0, 1<<31)
	c.invoke("statmount.edge.null", unix.SYS_STATMOUNT)
	c.invoke("listmount.error.flags", unix.SYS_LISTMOUNT, 0, 0, 0, 1<<31)
	c.invoke("open_tree_attr.error.flags", unix.SYS_OPEN_TREE_ATTR, bad, 0, 1<<31)
	c.invoke("open_tree_attr.edge.short", unix.SYS_OPEN_TREE_ATTR, bad, 0, 0, 0, 1)
	c.perfCalls("self")
}

func (c checks) perfCalls(mode string) {
	const bad = ^uintptr(0)
	attr := [16]uint64{1 | 128<<32, 9, 0, 0, 0, 1 | 1<<5 | 1<<6} // disabled software dummy, userspace only
	for _, tc := range []struct {
		label       string
		size, flags uintptr
	}{{"ok", 128, 8}, {"error", 128, 16}, {"edge", 63, 0}} {
		attr[0] = 1 | uint64(tc.size)<<32
		if fd := c.acquire("perf_event_open."+tc.label+"."+mode, unix.SYS_PERF_EVENT_OPEN, uintptr(unsafe.Pointer(&attr)), 0, bad, bad, tc.flags); fd >= 0 {
			unix.Close(fd)
		}
	}
}

func (c checks) modernEdges(dir string) {
	const bad = ^uintptr(0)
	c.invoke("close_range.error.reversed", unix.SYS_CLOSE_RANGE, 1, 0)
	c.invoke("close_range.edge.uint_max", unix.SYS_CLOSE_RANGE, 0xffffffff, 0xffffffff)
	c.invoke("openat2.edge.short", unix.SYS_OPENAT2, bad, 0, 0, 23)
	c.invoke("pidfd_getfd.edge.invalid_target", unix.SYS_PIDFD_GETFD, bad, bad, 0)
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_CLOEXEC})
	if c.record("sys.openat2.ok.directory", nil, err) {
		defer unix.Close(fd)
		var empty byte
		c.invoke("faccessat2.edge.empty_without_flag", unix.SYS_FACCESSAT2, uintptr(fd), uintptr(unsafe.Pointer(&empty)), 0, 0)
		c.invoke("fchmodat2.edge.empty_without_flag", unix.SYS_FCHMODAT2, uintptr(fd), uintptr(unsafe.Pointer(&empty)), 0700, 0)
		c.invoke("listxattrat.edge.size", unix.SYS_LISTXATTRAT, uintptr(fd), uintptr(unsafe.Pointer(&empty)), unix.AT_EMPTY_PATH)
		c.invoke("listxattrat.error.fd", unix.SYS_LISTXATTRAT, bad, uintptr(unsafe.Pointer(&empty)), unix.AT_EMPTY_PATH)
		name, _ := unix.BytePtrFromString("user.absent")
		c.invoke("removexattrat.error.missing", unix.SYS_REMOVEXATTRAT, uintptr(fd), uintptr(unsafe.Pointer(&empty)), unix.AT_EMPTY_PATH, uintptr(unsafe.Pointer(name)))
		c.invoke("removexattrat.edge.flags", unix.SYS_REMOVEXATTRAT, uintptr(fd), uintptr(unsafe.Pointer(&empty)), 1<<31, uintptr(unsafe.Pointer(name)))
	}
	if ep, err := unix.EpollCreate1(0); err == nil {
		defer unix.Close(ep)
		var event unix.EpollEvent
		var ts unix.Timespec
		c.invoke("epoll_pwait2.ok.empty", unix.SYS_EPOLL_PWAIT2, uintptr(ep), uintptr(unsafe.Pointer(&event)), 1, uintptr(unsafe.Pointer(&ts)), 0, 8)
		c.invoke("epoll_pwait2.edge.no_events", unix.SYS_EPOLL_PWAIT2, uintptr(ep), uintptr(unsafe.Pointer(&event)), 0, uintptr(unsafe.Pointer(&ts)), 0, 8)
	}
	if id, err := unix.PidfdOpen(unix.Getpid(), 0); err == nil {
		defer unix.Close(id)
		page, err := unix.Mmap(-1, 0, os.Getpagesize(), 3, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE)
		if err == nil {
			defer unix.Munmap(page)
			vec := unix.Iovec{Base: &page[0], Len: uint64(len(page))}
			c.invoke("process_madvise.ok.self", unix.SYS_PROCESS_MADVISE, uintptr(id), uintptr(unsafe.Pointer(&vec)), 1, unix.MADV_NORMAL)
		}
	}
}

func (c checks) wakeWaiter(name string, nr uintptr) {
	const flags = 128 | 2
	var word uint32
	waiter := struct {
		value           uint64
		addr            *uint32
		flags, reserved uint32
	}{addr: &word, flags: flags}
	done := make(chan struct{})
	woken := make(chan int, 1)
	go func() {
		for {
			select {
			case <-done:
				woken <- 0
				return
			default:
			}
			n, _, e := unix.Syscall6(unix.SYS_FUTEX_WAKE, uintptr(unsafe.Pointer(&word)), 1, 1, flags, 0, 0)
			if n != 0 || e != 0 {
				woken <- int(n)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var limit unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &limit)
	limit.Sec += 2
	var n uintptr
	var e unix.Errno
	if nr == unix.SYS_FUTEX_WAITV {
		n, _, e = unix.Syscall6(nr, uintptr(unsafe.Pointer(&waiter)), 1, 0, uintptr(unsafe.Pointer(&limit)), unix.CLOCK_MONOTONIC, 0)
	} else {
		n, _, e = unix.Syscall6(nr, uintptr(unsafe.Pointer(&word)), 0, 1, flags, uintptr(unsafe.Pointer(&limit)), unix.CLOCK_MONOTONIC)
	}
	close(done)
	c.record("sys."+name+".ok.woken", n, syscallError(e))
	c.record("sys.futex_wake.ok."+name, <-woken, nil)
	runtime.KeepAlive(waiter)
}
