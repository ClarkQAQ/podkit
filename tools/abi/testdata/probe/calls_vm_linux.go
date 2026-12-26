package main

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c.vmCalls()
		c.ioCalls(dir)
	})
}

func (c checks) vmCalls() {
	const bad = ^uintptr(0)
	brk, _, e := unix.Syscall(unix.SYS_BRK, 0, 0, 0)
	c.record("sys.brk.ok.query", brk != 0, syscallError(e))
	for _, tc := range []struct {
		key  string
		addr uintptr
	}{{"edge.same", brk}, {"error.limit", bad}} {
		n, _, err := unix.Syscall(unix.SYS_BRK, tc.addr, 0, 0)
		c.record("sys.brk."+tc.key, n == brk, syscallError(err))
	}
	var buf [16]byte
	c.invoke("getrandom.ok.bytes", unix.SYS_GETRANDOM, uintptr(unsafe.Pointer(&buf)), 16)
	c.invoke("getrandom.error.bad_flags", unix.SYS_GETRANDOM, 0, 1, 8)
	c.invoke("getrandom.error.incompatible", unix.SYS_GETRANDOM, 0, 0, 6)
	c.invoke("getrandom.edge.empty", unix.SYS_GETRANDOM)
	c.invoke("membarrier.ok.query", unix.SYS_MEMBARRIER)
	c.invoke("membarrier.error.command", unix.SYS_MEMBARRIER, 3)
	c.invoke("membarrier.error.flags", unix.SYS_MEMBARRIER, 0, 1)
	c.invoke("membarrier.edge.before_register", unix.SYS_MEMBARRIER, 8)
	c.invoke("membarrier.ok.register", unix.SYS_MEMBARRIER, 16)
	c.invoke("membarrier.ok.private", unix.SYS_MEMBARRIER, 8)
	c.invoke("membarrier.edge.registrations", unix.SYS_MEMBARRIER, 1<<9)
	c.invoke("membarrier.edge.sync_unregistered", unix.SYS_MEMBARRIER, 32)
	c.invoke("membarrier.edge.rseq_unregistered", unix.SYS_MEMBARRIER, 128)
	c.invoke("membarrier.ok.sync_register", unix.SYS_MEMBARRIER, 64)
	c.invoke("membarrier.ok.sync", unix.SYS_MEMBARRIER, 32)
	c.invoke("membarrier.ok.rseq_register", unix.SYS_MEMBARRIER, 256)
	c.invoke("membarrier.ok.rseq", unix.SYS_MEMBARRIER, 128, 1, 0)
	c.invoke("membarrier.ok.global_register", unix.SYS_MEMBARRIER, 4)
	c.invoke("membarrier.ok.global", unix.SYS_MEMBARRIER, 2)
	c.invoke("membarrier.edge.all_registrations", unix.SYS_MEMBARRIER, 512)
	c.invoke("process_vm_readv.edge.empty", unix.SYS_PROCESS_VM_READV, uintptr(unix.Getpid()))
	c.invoke("process_vm_writev.edge.empty", unix.SYS_PROCESS_VM_WRITEV, uintptr(unix.Getpid()))
	c.invoke("mlockall.error.flags", unix.SYS_MLOCKALL, 8)
	c.invoke("mlockall.edge.onfault_only", unix.SYS_MLOCKALL, 4)
	// Release the future lock policy before returning to the Go allocator.
	_, _, e = unix.Syscall(unix.SYS_MLOCKALL, 2, 0, 0)
	_, _, unlock := unix.Syscall(unix.SYS_MUNLOCKALL, 0, 0, 0)
	c.record("sys.mlockall.ok.future", nil, syscallError(e))
	c.record("sys.munlockall.ok.release", nil, syscallError(unlock))
	c.invoke("munlockall.edge.empty", unix.SYS_MUNLOCKALL)
	page := uintptr(os.Getpagesize())
	mem, err := unix.Mmap(-1, 0, int(page)*2, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_SHARED)
	if !c.record("sys.mmap.ok.vm", nil, err) {
		return
	}
	defer unix.Munmap(mem)
	mem[0] = 1
	mem[page] = 2
	addr := uintptr(unsafe.Pointer(&mem[0]))
	c.protectionKeys(addr, page)
	// The first execute-only mapping reserves a key until the mm goes away.
	if checkExecuteKey != nil {
		checkExecuteKey(c)
	}
	c.invoke("msync.ok.sync", unix.SYS_MSYNC, addr, page, unix.MS_SYNC)
	c.invoke("msync.error.unaligned", unix.SYS_MSYNC, addr+1, page, 0)
	c.invoke("msync.error.conflict", unix.SYS_MSYNC, addr, page, unix.MS_SYNC|unix.MS_ASYNC)
	c.invoke("msync.error.unmapped", unix.SYS_MSYNC, 0, page, unix.MS_SYNC)
	c.invoke("msync.edge.empty", unix.SYS_MSYNC, addr, 0, unix.MS_ASYNC)
	for _, tc := range []struct {
		name      string
		nr, flags uintptr
	}{{"mlock", unix.SYS_MLOCK, 0}, {"munlock", unix.SYS_MUNLOCK, 0}, {"mlock2", unix.SYS_MLOCK2, 1}} {
		c.invoke(tc.name+".ok.unaligned", tc.nr, addr+1, 1, tc.flags)
		c.invoke(tc.name+".error.unmapped", tc.nr, 0, page, tc.flags)
		c.invoke(tc.name+".edge.empty", tc.nr, addr, 0, tc.flags)
	}
	c.invoke("mlock2.error.flags", unix.SYS_MLOCK2, addr, page, 2)
	c.invoke("msync.error.locked", unix.SYS_MSYNC, addr, page, unix.MS_INVALIDATE)
	unix.Munlock(mem)
	var resident byte
	_, _, e = unix.Syscall(unix.SYS_MINCORE, addr, page, uintptr(unsafe.Pointer(&resident)))
	c.record("sys.mincore.ok.touched", resident, syscallError(e))
	c.invoke("mincore.error.unaligned", unix.SYS_MINCORE, addr+1, 1, 0)
	c.invoke("mincore.edge.empty", unix.SYS_MINCORE, addr, 0, 0)
	c.invoke("mbind.error.unaligned", unix.SYS_MBIND, addr+1, page)
	var policy int32
	c.invoke("get_mempolicy.ok.current", unix.SYS_GET_MEMPOLICY, uintptr(unsafe.Pointer(&policy)))
	c.record("sys.get_mempolicy.edge.default_mode", policy, nil)
	c.invoke("get_mempolicy.edge.no_output", unix.SYS_GET_MEMPOLICY)
	c.invoke("get_mempolicy.error.flags", unix.SYS_GET_MEMPOLICY, 0, 0, 0, 0, 8)
	c.invoke("set_mempolicy.ok.default", unix.SYS_SET_MEMPOLICY)
	c.invoke("set_mempolicy.error.mode", unix.SYS_SET_MEMPOLICY, 99)
	c.invoke("set_mempolicy.edge.empty_bind", unix.SYS_SET_MEMPOLICY, 2)
	var mask uint64 = 1
	c.invoke("migrate_pages.ok.same", unix.SYS_MIGRATE_PAGES, 0, 64, uintptr(unsafe.Pointer(&mask)), uintptr(unsafe.Pointer(&mask)))
	c.invoke("migrate_pages.error.pid", unix.SYS_MIGRATE_PAGES, 1<<30, 64, uintptr(unsafe.Pointer(&mask)), uintptr(unsafe.Pointer(&mask)))
	c.invoke("migrate_pages.edge.empty", unix.SYS_MIGRATE_PAGES)
	var node int32 = -1
	_, _, e = unix.Syscall6(unix.SYS_MOVE_PAGES, 0, 1, uintptr(unsafe.Pointer(&addr)), 0, uintptr(unsafe.Pointer(&node)), 0)
	c.record("sys.move_pages.ok.query", node, syscallError(e))
	c.invoke("move_pages.error.flags", unix.SYS_MOVE_PAGES, 0, 1, 0, 0, 0, 1)
	c.invoke("move_pages.edge.empty", unix.SYS_MOVE_PAGES)
	c.invoke("remap_file_pages.error.prot", unix.SYS_REMAP_FILE_PAGES, addr, page, 1)
	c.invoke("remap_file_pages.edge.empty", unix.SYS_REMAP_FILE_PAGES, addr, 0)
	c.invoke("remap_file_pages.ok.alias", unix.SYS_REMAP_FILE_PAGES, addr+page, page, 0, 0)
	c.record("sys.remap_file_pages.ok.contents", mem[page], nil)
	c.invoke("remap_file_pages.ok.restore", unix.SYS_REMAP_FILE_PAGES, addr+page, page, 0, 1)
	c.record("sys.remap_file_pages.ok.original", mem[page], nil)
}

func (c checks) ioCalls(dir string) {
	const bad = ^uintptr(0)
	fd, err := unix.Open(dir+"/src", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
	if !c.record("io.source", nil, err) {
		return
	}
	defer unix.Close(fd)
	dest, err := unix.Open(dir+"/dest", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
	if !c.record("io.destination", nil, err) {
		return
	}
	defer unix.Close(dest)
	input := [][]byte{[]byte("ab"), []byte("c")}
	output := [][]byte{make([]byte, 3)}
	n, err := unix.Pwritev2(fd, input, 0, 0)
	c.record("sys.pwritev2.ok.vector", n, err)
	n, err = unix.Preadv2(fd, output, 0, 0)
	c.record("sys.preadv2.ok.vector", []any{n, string(output[0])}, err)
	src, dst := uintptr(fd), uintptr(dest)
	for _, tc := range []struct {
		name string
		nr   uintptr
	}{{"preadv2", unix.SYS_PREADV2}, {"pwritev2", unix.SYS_PWRITEV2}} {
		c.invoke(tc.name+".error.badfd", tc.nr, bad, 0, 1)
		c.invoke(tc.name+".edge.empty", tc.nr, src, 0, 0)
		c.invoke(tc.name+".error.flag", tc.nr, src, 0, 1, 0, 0, 1<<30)
	}
	c.invoke("copy_file_range.ok.copy", unix.SYS_COPY_FILE_RANGE, src, 0, dst, 0, 3)
	c.invoke("copy_file_range.error.flags", unix.SYS_COPY_FILE_RANGE, src, 0, dst, 0, 3, 1)
	c.invoke("copy_file_range.edge.empty", unix.SYS_COPY_FILE_RANGE, src, 0, dst, 0, 0)
	c.invoke("syncfs.ok.file", unix.SYS_SYNCFS, src)
	c.invoke("syncfs.error.badfd", unix.SYS_SYNCFS, bad)
	if p, err := unix.Open(dir, unix.O_PATH, 0); err == nil {
		defer unix.Close(p)
		c.invoke("syncfs.edge.path", unix.SYS_SYNCFS, uintptr(p))
	}
	c.invoke("fadvise64.ok.normal", unix.SYS_FADVISE64, src, 0, 3, 0)
	c.invoke("fadvise64.error.invalid_advice", unix.SYS_FADVISE64, src, 0, 3, 6)
	c.invoke("fadvise64.error.length", unix.SYS_FADVISE64, src, 0, bad, 0)
	c.invoke("fadvise64.edge.to_eof", unix.SYS_FADVISE64, src, 0, 0, 3)
	c.invoke("readahead.ok.file", unix.SYS_READAHEAD, src, 0, 3)
	c.invoke("readahead.error.fd", unix.SYS_READAHEAD, bad)
	c.invoke("readahead.edge.empty", unix.SYS_READAHEAD, src)
	var sx unix.Statx_t
	c.record("sys.statx.error.mask", nil, unix.Statx(fd, "", unix.AT_EMPTY_PATH, 1<<31, &sx))
	c.record("sys.statx.edge.zero_mask", nil, unix.Statx(fd, "", unix.AT_EMPTY_PATH, 0, &sx))
	c.invoke("cachestat.error.fd", unix.SYS_CACHESTAT, bad)
	c.invoke("cachestat.edge.null", unix.SYS_CACHESTAT, src)
	c.invoke("name_to_handle_at.error.null", unix.SYS_NAME_TO_HANDLE_AT, src)
	c.invoke("open_by_handle_at.error.fd", unix.SYS_OPEN_BY_HANDLE_AT, bad)
	c.invoke("open_by_handle_at.edge.null", unix.SYS_OPEN_BY_HANDLE_AT, src)
	if h, _, err := unix.NameToHandleAt(fd, "", unix.AT_EMPTY_PATH); err == nil {
		alt, err := unix.OpenByHandleAt(fd, h, unix.O_RDONLY)
		if c.record("sys.open_by_handle_at.ok.reopen", nil, err) {
			unix.Close(alt)
		}
	}
	c.invoke("fanotify_init.error.flags", unix.SYS_FANOTIFY_INIT, bad)
}

var checkExecuteKey func(checks)

func (c checks) protectionKeys(addr, page uintptr) {
	const bad = ^uintptr(0)
	const rw = unix.PROT_READ | unix.PROT_WRITE
	c.invoke("pkey_mprotect.ok.default", unix.SYS_PKEY_MPROTECT, addr, page, rw, 0)
	c.invoke("pkey_mprotect.error.key", unix.SYS_PKEY_MPROTECT, addr, page, rw, bad-1)
	c.invoke("pkey_mprotect.edge.no_key", unix.SYS_PKEY_MPROTECT, addr, page, rw, bad)
	c.invoke("pkey_mprotect.edge.empty_invalid", unix.SYS_PKEY_MPROTECT, addr, 0, rw, bad-1)
	c.invoke("pkey_alloc.error.flags", unix.SYS_PKEY_ALLOC, 1)
	c.invoke("pkey_alloc.error.invalid_rights", unix.SYS_PKEY_ALLOC, 0, 16)
	c.invoke("pkey_alloc.edge.disable_read", unix.SYS_PKEY_ALLOC, 0, 8)
	c.invoke("pkey_alloc.edge.rights", unix.SYS_PKEY_ALLOC, 0, 4)
	c.invoke("pkey_free.error.negative", unix.SYS_PKEY_FREE, bad)
	c.invoke("pkey_free.edge.unallocated", unix.SYS_PKEY_FREE, 15)
	// Freeing the default key is legal and would change later tests in this mm.
	pid, errno := spawnProbe(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, [6]uintptr{unix.SYS_PKEY_FREE, 0})
	c.childResult("pkey_free.ok.default_child", pid, errno, false)
	c.invoke("pkey_mprotect.ok.parent_default", unix.SYS_PKEY_MPROTECT, addr, page, rw, 0)

	const noAccess, noWrite = 1, 2
	key, errno := c.invoke("pkey_alloc.ok.allocate", unix.SYS_PKEY_ALLOC, 0, noWrite)
	if errno != 0 {
		return
	}
	defer func() {
		c.invoke("pkey_mprotect.ok.restore", unix.SYS_PKEY_MPROTECT, addr, page, rw, 0)
		c.invoke("pkey_free.ok.release", unix.SYS_PKEY_FREE, key)
	}()
	c.invoke("pkey_mprotect.ok.partial_page", unix.SYS_PKEY_MPROTECT, addr, 1, rw, key)
	// Exercise copy_from_user and copy_to_user without dereferencing denied pages in Go.
	check := func(name string) {
		fd, err := unix.Eventfd(1, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if !c.record("pkey.event."+name, nil, err) {
			return
		}
		defer unix.Close(fd)
		c.invoke("write.edge.pkey_"+name, unix.SYS_WRITE, uintptr(fd), addr, 8)
		c.invoke("read.edge.pkey_"+name, unix.SYS_READ, uintptr(fd), addr, 8)
	}
	check("no_write")
	c.invoke("mprotect.edge.preserve_key", unix.SYS_MPROTECT, addr, page, rw)
	check("after_mprotect")
	pid, errno = spawnProbe(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, [6]uintptr{unix.SYS_PKEY_FREE, key})
	c.childResult("pkey_free.ok.inherited", pid, errno, false)
	c.invoke("pkey_free.edge.mapped", unix.SYS_PKEY_FREE, key)
	c.invoke("pkey_free.error.repeated", unix.SYS_PKEY_FREE, key)
	c.invoke("pkey_mprotect.error.freed", unix.SYS_PKEY_MPROTECT, addr, page, rw, key)
	check("freed")
	key, errno = c.invoke("pkey_alloc.ok.reuse", unix.SYS_PKEY_ALLOC, 0, noAccess)
	if errno != 0 {
		return
	}
	check("reallocated")
	var extra []uintptr
	for i := 0; i < 15; i++ {
		next, _, e := unix.Syscall(unix.SYS_PKEY_ALLOC, 0, 0, 0)
		if e != 0 {
			c.record("sys.pkey_alloc.edge.exhausted", nil, syscallError(e))
			break
		}
		extra = append(extra, next)
	}
	c.record("pkey.extra", extra, nil)
	for _, n := range extra {
		unix.Syscall(unix.SYS_PKEY_FREE, n, 0, 0)
	}
}
