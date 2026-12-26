package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c checks) secretExtra() {
	fd, err := unix.MemfdSecret(unix.O_CLOEXEC)
	if !c.record("secret.copy_fd", nil, err) {
		return
	}
	defer unix.Close(fd)
	page := os.Getpagesize()
	if !c.record("secret.copy_size", nil, unix.Ftruncate(fd, int64(page))) {
		return
	}
	mem, err := unix.Mmap(fd, 0, 2*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if !c.record("secret.copy_map", nil, err) {
		return
	}
	defer unix.Munmap(mem)
	// Use syscalls for every access, including getrandom (the vDSO would
	// store directly). The second page is beyond EOF and can raise SIGBUS.
	addr := uintptr(unsafe.Pointer(&mem[0]))
	first := mem[:page]
	c.record("secret.willneed", nil, unix.Madvise(first, unix.MADV_WILLNEED))
	c.record("secret.populate_read", nil, unix.Madvise(first, unix.MADV_POPULATE_READ))
	c.record("secret.populate_write", nil, unix.Madvise(first, unix.MADV_POPULATE_WRITE))
	c.record("secret.mlock", nil, unix.Mlock(first))
	_, _, errno := unix.Syscall(unix.SYS_MLOCK2, addr, uintptr(page), unix.MLOCK_ONFAULT)
	c.record("secret.mlock_onfault", nil, syscallError(errno))
	c.record("secret.munlock", nil, unix.Munlock(first))
	resident := func(name string) {
		var v [2]byte
		_, _, errno := unix.Syscall(unix.SYS_MINCORE, addr, uintptr(len(mem)), uintptr(unsafe.Pointer(&v)))
		c.record("secret."+name, [2]byte{v[0] & 1, v[1] & 1}, syscallError(errno))
	}
	resident("before_copy")
	n, _, errno := unix.Syscall(unix.SYS_GETRANDOM, addr+uintptr(page)-1, 2, 0)
	c.record("secret.short_copy", n, syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_GETRANDOM, addr+uintptr(page), 1, 0)
	c.record("secret.beyond_eof", nil, syscallError(errno))
	resident("after_copy")
	n, _, errno = unix.Syscall6(unix.SYS_FUTEX, addr, 1, 1, 0, 0, 0)
	c.record("secret.futex_wake", n, syscallError(errno))
	n, _, errno = unix.Syscall6(unix.SYS_FUTEX, addr, 1|128, 1, 0, 0, 0)
	c.record("secret.futex_wake_private", n, syscallError(errno))
	c.secretTransfers(first)
	if c.record("secret.protect_read", nil, unix.Mprotect(first, unix.PROT_READ)) {
		_, _, errno = unix.Syscall(unix.SYS_GETRANDOM, addr, 1, 0)
		c.record("secret.copy_readonly", nil, syscallError(errno))
	}
}

func (c checks) secretTransfers(mem []byte) {
	plain, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if !c.record("secret.plain_map", nil, err) {
		return
	}
	defer unix.Munmap(plain)
	local := func(b []byte) []unix.Iovec { return []unix.Iovec{{Base: &b[0], Len: 4}} }
	remote := func(b []byte) []unix.RemoteIovec {
		return []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&b[0])), Len: 4}}
	}
	pid := unix.Getpid()
	copy(plain, "test")
	n, err := unix.ProcessVMReadv(pid, local(mem), remote(plain), 0)
	c.record("secret.process_vm_read_local", n, err)
	clear(plain[:4])
	n, err = unix.ProcessVMWritev(pid, local(mem), remote(plain), 0)
	c.record("secret.process_vm_write_local", n, err)
	c.record("secret.process_vm_contents", string(plain[:4]), nil)
	n, err = unix.ProcessVMReadv(pid, local(plain), remote(mem), 0)
	c.record("secret.process_vm_read_remote", n, err)
	n, err = unix.ProcessVMWritev(pid, local(plain), remote(mem), 0)
	c.record("secret.process_vm_write_remote", n, err)

	var params [120]byte // struct io_uring_params
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params)), 0)
	if c.record("secret.uring_setup", nil, syscallError(errno)) {
		vec := local(mem)
		_, _, errno = unix.Syscall6(unix.SYS_IO_URING_REGISTER, fd, 0, uintptr(unsafe.Pointer(&vec[0])), 1, 0, 0)
		c.record("secret.uring_register_buffers", nil, syscallError(errno))
		unix.Close(int(fd))
	}
	var pipe [2]int
	if !c.record("secret.pipe", nil, unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC)) {
		return
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	n, err = unix.Write(pipe[1], mem[:4])
	c.record("secret.pipe_write", n, err)
	n, err = unix.Read(pipe[0], mem[4:8])
	c.record("secret.pipe_read", n, err)
	n, err = unix.Write(pipe[1], mem[4:8])
	c.record("secret.pipe_rewrite", n, err)
	n, err = unix.Vmsplice(pipe[0], local(mem), unix.SPLICE_F_NONBLOCK)
	c.record("secret.vmsplice_from_pipe", n, err)
	n, err = unix.Vmsplice(pipe[1], local(mem), unix.SPLICE_F_NONBLOCK)
	c.record("secret.vmsplice_to_pipe", n, err)
}
