//go:build linux || darwin

package jit

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// Keep separate write and execute views so publishing a block does not
// require two protection changes and a host TLB shootdown on every miss.
func (c *Cache) allocate(size int) error {
	if c.dual(size) {
		return nil
	}
	var err error
	c.arena, err = unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	return err
}

var hostPageSize = unix.Getpagesize()

func install(dst, src []byte) bool {
	ptr := unsafe.Pointer(&dst[0])
	offset := int(uintptr(ptr) & uintptr(hostPageSize-1))
	pages := unsafe.Slice((*byte)(unsafe.Add(ptr, -offset)), offset+len(dst))
	if unix.Mprotect(pages, unix.PROT_READ|unix.PROT_WRITE) != nil {
		return false
	}
	copy(dst, src)
	if unix.Mprotect(pages, unix.PROT_READ|unix.PROT_EXEC) != nil {
		return false
	}
	flushCode(uintptr(ptr), uintptr(ptr)+uintptr(len(src)))
	return true
}

func (c *Cache) release() {
	if c.writer != nil {
		c.releaseDual()
		return
	}
	_ = unix.Munmap(c.arena)
}
