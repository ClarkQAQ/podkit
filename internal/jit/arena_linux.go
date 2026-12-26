package jit

import "golang.org/x/sys/unix"

func (c *Cache) dual(size int) bool {
	fd, err := unix.MemfdCreate("podkit-jit", unix.MFD_CLOEXEC)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if unix.Ftruncate(fd, int64(size)) != nil {
		return false
	}
	rx, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_SHARED)
	if err != nil {
		return false
	}
	rw, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		unix.Munmap(rx)
		return false
	}
	c.arena, c.writer = rx, rw
	return true
}

func (c *Cache) releaseDual() {
	unix.Munmap(c.writer)
	unix.Munmap(c.arena)
}
