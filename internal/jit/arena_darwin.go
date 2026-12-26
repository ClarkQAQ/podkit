package jit

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Use Go's Darwin system-call bridge to keep the core independent of the
// optional display and device libraries and their different foreign ABIs.
//
//go:cgo_import_dynamic libc_mach_task_self mach_task_self "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_mach_vm_remap mach_vm_remap "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_mach_vm_deallocate mach_vm_deallocate "/usr/lib/libSystem.B.dylib"
//go:linkname machCall syscall.syscall6
//go:uintptrescapes
func machCall(fn, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, syscall.Errno)

var machSelf, machRemap, machDeallocate uintptr

func (c *Cache) dual(size int) bool {
	w, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return false
	}
	var cur, max int32
	var p unsafe.Pointer
	task, _, _ := machCall(machSelf, 0, 0, 0, 0, 0, 0)
	status, _, _ := machCall(machRemap, task, uintptr(unsafe.Pointer(&p)), uintptr(size), uintptr(unsafe.Pointer(&w[0])), uintptr(unsafe.Pointer(&cur)), uintptr(unsafe.Pointer(&max)))
	if status != 0 {
		unix.Munmap(w)
		return false
	}
	rx := unsafe.Slice((*byte)(p), size)
	if unix.Mprotect(rx, unix.PROT_READ|unix.PROT_EXEC) != nil {
		machCall(machDeallocate, task, uintptr(p), uintptr(size), 0, 0, 0)
		unix.Munmap(w)
		return false
	}
	c.arena, c.writer = rx, w
	return true
}

func (c *Cache) releaseDual() {
	task, _, _ := machCall(machSelf, 0, 0, 0, 0, 0, 0)
	machCall(machDeallocate, task, uintptr(unsafe.Pointer(&c.arena[0])), uintptr(len(c.arena)), 0, 0, 0)
	unix.Munmap(c.writer)
}

func init() {
	// Rosetta translates each x86 block again and cannot reliably observe
	// patches via the writable alias. Publish immutable instructions, remap
	// on rollover and let the interpreter handle infrequent paths.
	if v, _ := unix.SysctlUint32("sysctl.proc_translated"); v == 1 {
		appendOnly = true
	}
}
