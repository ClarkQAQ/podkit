package main

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, _ string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		size := unix.Getpagesize()
		data, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE)
		if !c.record("advice.map", nil, err) {
			return
		}
		defer unix.Munmap(data)
		data[0] = 42
		for _, tc := range []struct {
			name string
			op   int
		}{
			{"dontfork", unix.MADV_DONTFORK}, {"dofork", unix.MADV_DOFORK},
			{"wipe", unix.MADV_WIPEONFORK}, {"keep", unix.MADV_KEEPONFORK},
		} {
			if c.record("sys.madvise.ok."+tc.name, nil, unix.Madvise(data, tc.op)) {
				c.childByte(tc.name, data)
			}
		}
		c.record("advice.parent", data[0], nil)
		if c.record("advice.lock", nil, unix.Mlock(data)) {
			c.record("sys.madvise.error.locked_guard", nil, unix.Madvise(data, unix.MADV_GUARD_INSTALL))
			c.record("advice.unlock", nil, unix.Munlock(data))
		}
		c.guards(data, "private")
		shared, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_SHARED)
		if c.record("advice.shared", nil, err) {
			defer unix.Munmap(shared)
			shared[0] = 37
			c.record("sys.madvise.error.wipe_shared", nil, unix.Madvise(shared, unix.MADV_WIPEONFORK))
			c.guards(shared, "shared")
		}
	})
}

// A kernel copy can report EFAULT without allowing a bad guest access to
// tear down the test process. The child exits with the write's errno.
func (c checks) childByte(key string, page []byte) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		c.record("advice.pipe."+key, nil, err)
		return
	}
	defer unix.Close(fds[0])
	pid, e := spawnProbe(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, [6]uintptr{unix.SYS_WRITE, uintptr(fds[1]), uintptr(unsafe.Pointer(&page[0])), 1})
	unix.Close(fds[1])
	if !c.record("advice.clone."+key, nil, syscallError(e)) {
		return
	}
	status, err := waitChild(pid)
	c.record("sys.madvise.edge.child_"+key, status.ExitStatus(), err)
	var b [1]byte
	n, err := unix.Read(fds[0], b[:])
	c.record("advice.content."+key, [2]int{n, int(b[0])}, err)
}

func (c checks) guards(page []byte, key string) {
	if !c.record("sys.madvise.ok.guard_"+key, nil, unix.Madvise(page, unix.MADV_GUARD_INSTALL)) {
		return
	}
	c.record("sys.madvise.edge.repeat_guard_"+key, nil, unix.Madvise(page, unix.MADV_GUARD_INSTALL))
	var vec byte
	addr := uintptr(unsafe.Pointer(&page[0]))
	_, _, e := unix.Syscall(unix.SYS_MINCORE, addr, uintptr(len(page)), uintptr(unsafe.Pointer(&vec)))
	c.record("sys.mincore.edge.guard_"+key, vec, syscallError(e))
	c.record("sys.madvise.edge.guard_write_"+key, nil, unix.Madvise(page, unix.MADV_POPULATE_WRITE))
	c.record("sys.madvise.edge.guard_discard_"+key, nil, unix.Madvise(page, unix.MADV_DONTNEED))
	c.record("sys.mprotect.edge.guard_"+key, nil, unix.Mprotect(page, unix.PROT_READ))
	pid, e := readGuard(&page[0])
	c.childResult("madvise.edge.guard_read_"+key, pid, e, true)
	c.childByte("guard_"+key, page)
	c.record("sys.madvise.edge.populate_guard_"+key, nil, unix.Madvise(page, unix.MADV_POPULATE_READ))
	err := unix.Mlock(page)
	c.record("sys.mlock.edge.guard_"+key, nil, err)
	c.record("sys.munlock.edge.guard_"+key, nil, unix.Munlock(page))
	if c.record("sys.madvise.ok.remove_guard_"+key, nil, unix.Madvise(page, unix.MADV_GUARD_REMOVE)) {
		c.childByte("removed_"+key, page)
	}
	c.record("sys.madvise.edge.repeat_remove_"+key, nil, unix.Madvise(page, unix.MADV_GUARD_REMOVE))
}

//go:nosplit
func readGuard(p *byte) (uintptr, syscall.Errno) {
	pid, _, err := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
	if pid != 0 || err != 0 {
		return pid, err
	}
	var action [4]uintptr
	syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGSEGV), uintptr(unsafe.Pointer(&action)), 0, 8, 0, 0)
	syscall.RawSyscall(unix.SYS_EXIT, uintptr(*p), 0, 0)
	for {
	}
}
