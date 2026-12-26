package main

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func readPKRU() uint32
func writePKRU(rights uint32)

func init() {
	checkExecuteKey = probeExecuteKey
	registerSuite(func(c checks, _ string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		key, errno := c.invoke("pkey_alloc.ok.thread", unix.SYS_PKEY_ALLOC, 0, 1)
		if errno != 0 || key == 0 {
			return
		}
		defer unix.Syscall(unix.SYS_PKEY_FREE, key, 0, 0)
		before := readPKRU()
		shift := 2 * key
		c.record("pkey.register.initial", before>>shift&3, nil)
		page := os.Getpagesize()
		buf, err := unix.Mmap(-1, 0, 3*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
		if !c.record("pkey.register.map", nil, err) {
			return
		}
		defer unix.Munmap(buf)
		addr := uintptr(unsafe.Pointer(&buf[0]))
		if _, errno = c.invoke("pkey_mprotect.ok.thread", unix.SYS_PKEY_MPROTECT, addr, uintptr(page), 3, key); errno != 0 {
			return
		}
		// Only temporary mappings use this key. Restore it before returning the OS thread.
		defer writePKRU(before)
		writePKRU(before &^ (3 << shift))
		buf[0] = 42
		writePKRU(before&^(3<<shift) | (2 << shift))
		c.record("pkey.register.readonly", []any{readPKRU() >> shift & 3, buf[0]}, nil)
		store := func(key string, ptr uintptr) {
			fd, err := unix.Eventfd(1, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
			if !c.record("pkey.register.event."+key, nil, err) {
				return
			}
			defer unix.Close(fd)
			c.invoke("read.edge.pkey_"+key, unix.SYS_READ, uintptr(fd), ptr, 8)
		}
		store("register", addr)
		p := uintptr(page)
		if _, errno = c.invoke("munmap.edge.pkey_spare", unix.SYS_MUNMAP, addr+p, p); errno == 0 {
			if c.remapCall("pkey_grow", addr, p, 2*p, 0, 0) {
				store("expanded", addr+p)
				store("neighbor", addr+2*p)
				flags := uintptr(unix.MREMAP_FIXED | unix.MREMAP_MAYMOVE | unix.MREMAP_DONTUNMAP)
				if c.remapCall("pkey_move", addr+p, p, p, flags, addr+2*p) {
					store("moved", addr+2*p)
					store("refault", addr+p)
				}
			}
		}
	})
}

func probeExecuteKey(c checks) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	key, errno := c.invoke("pkey_alloc.ok.before_exec", unix.SYS_PKEY_ALLOC, 0, 0)
	if errno != 0 {
		return
	}
	defer unix.Syscall(unix.SYS_PKEY_FREE, key, 0, 0)
	page := uintptr(os.Getpagesize())
	buf, err := unix.Mmap(-1, 0, int(page), unix.PROT_EXEC, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if !c.record("pkey.execute.map", nil, err) {
		return
	}
	defer unix.Munmap(buf)
	addr := uintptr(unsafe.Pointer(&buf[0]))
	next, errno := c.invoke("pkey_alloc.ok.after_exec", unix.SYS_PKEY_ALLOC, 0, 0)
	if errno != 0 {
		return
	}
	defer unix.Syscall(unix.SYS_PKEY_FREE, next, 0, 0)
	reserved := key + 1
	c.invoke("pkey_mprotect.edge.reserved", unix.SYS_PKEY_MPROTECT, addr, page, unix.PROT_READ, reserved)
	c.invoke("pkey_free.edge.reserved", unix.SYS_PKEY_FREE, reserved)
	c.record("pkey.execute.rights", readPKRU()>>(2*reserved)&3, nil)
	fd, err := unix.Eventfd(1, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if !c.record("pkey.execute.event", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.invoke("mprotect.edge.from_exec", unix.SYS_MPROTECT, addr, page, unix.PROT_READ)
	c.invoke("write.edge.from_exec", unix.SYS_WRITE, uintptr(fd), addr, 8)
	c.invoke("mprotect.edge.to_exec", unix.SYS_MPROTECT, addr, page, unix.PROT_EXEC)
	c.invoke("write.edge.to_exec", unix.SYS_WRITE, uintptr(fd), addr, 8)
	c.invoke("pkey_mprotect.edge.explicit", unix.SYS_PKEY_MPROTECT, addr, page, unix.PROT_EXEC, key)
	c.invoke("write.edge.explicit", unix.SYS_WRITE, uintptr(fd), addr, 8)
}
