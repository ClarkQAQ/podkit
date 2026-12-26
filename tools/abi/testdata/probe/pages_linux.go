package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c checks) privateMemory() {
	// Invalid flags bypass allocation even where the CPU supports CET or GCS.
	_, _, errno := unix.Syscall(unix.SYS_MAP_SHADOW_STACK, 0, 0, ^uintptr(0))
	c.record("context.shadow_stack.invalid_flags", nil, syscallError(errno))
	fd, err := unix.MemfdSecret(1)
	if c.record("secret.invalid_flags", nil, err) {
		unix.Close(fd)
	}
	fd, err = unix.MemfdSecret(unix.O_CLOEXEC)
	if !c.record("secret.create", nil, err) {
		return
	}
	defer unix.Close(fd)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	c.record("secret.cloexec", flags&unix.FD_CLOEXEC != 0, err)
	page := os.Getpagesize()
	if !c.record("secret.truncate", nil, unix.Ftruncate(fd, int64(page))) {
		return
	}
	c.record("secret.resize", nil, unix.Ftruncate(fd, int64(2*page)))
	var st unix.Stat_t
	if c.record("secret.stat", nil, unix.Fstat(fd, &st)) {
		c.record("secret.one_page", st.Size == int64(page), nil)
	}
	var b [1]byte
	n, err := unix.Read(fd, b[:])
	c.record("secret.read", n, err)
	n, err = unix.Write(fd, b[:])
	c.record("secret.write", n, err)
	mem, err := unix.Mmap(fd, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if c.record("secret.private", nil, err) {
		unix.Munmap(mem)
	}
	mem, err = unix.Mmap(fd, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if c.record("secret.shared", nil, err) {
		defer unix.Munmap(mem)
		// Do not fault in secret pages directly. A low RLIMIT_MEMLOCK can
		// raise SIGBUS. Instead check whether a kernel copy is rejected.
		_, _, errno = unix.Syscall(unix.SYS_GETRANDOM, uintptr(unsafe.Pointer(&mem[0])), 1, 0)
		c.record("secret.kernel_copy", nil, syscallError(errno))
	}
}

func (c checks) userfault() {
	// Linux UAPI linux/userfaultfd.h. Restrict notifications to user mode.
	fd, _, errno := unix.Syscall(unix.SYS_USERFAULTFD, 1|unix.O_NONBLOCK|unix.O_CLOEXEC, 0, 0)
	if !c.record("uffd.create", nil, syscallError(errno)) {
		return
	}
	defer unix.Close(int(fd))
	ioctl := func(name string, req uintptr, data *uint64) bool {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(data)))
		return c.record("uffd."+name, nil, syscallError(errno))
	}
	var msg [32]byte
	n, err := unix.Read(int(fd), msg[:])
	c.record("uffd.before_api", n, err)
	api := [3]uint64{0xaa, 0, 0}
	if !ioctl("api", 0xc018aa3f, &api[0]) {
		return
	}
	const ops = 1<<63 | 3
	c.record("uffd.registration_supported", api[0] == 0xaa && api[2]&ops == ops, nil)
	n, err = unix.Read(int(fd), msg[:])
	c.record("uffd.empty_read", n, err)
	page := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, page*3, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if !c.record("uffd.mmap", nil, err) {
		return
	}
	defer unix.Munmap(mem)
	mem[2*page] = 0x6e
	start, length := uint64(uintptr(unsafe.Pointer(&mem[0]))), uint64(page)
	r := [4]uint64{start, 2 * length, 1, 0}
	if !ioctl("register_missing", 0xc020aa00, &r[0]) {
		return
	}
	c.record("uffd.resolution_supported", r[3]&0x1c == 0x1c, nil)
	// Populate before access so no reference kernel needs a fault handler.
	copyPage := [5]uint64{start, start + 2*length, length, 0, 0}
	copied := ioctl("copy", 0xc028aa03, &copyPage[0])
	if copied {
		c.record("uffd.copy_length", copyPage[4] == length, nil)
		ioctl("copy_existing", 0xc028aa03, &copyPage[0])
	}
	zero := [4]uint64{start + length, length, 0, 0}
	zeroed := ioctl("zeropage", 0xc020aa04, &zero[0])
	if zeroed {
		c.record("uffd.zero_length", zero[3] == length, nil)
	}
	ioctl("wake", 0x8010aa02, &r[0])
	if ioctl("unregister", 0x8010aa01, &r[0]) && copied && zeroed {
		c.record("uffd.contents", mem[0] == 0x6e && mem[page] == 0, nil)
	}
}
