package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c checks) auxiliaryVector() {
	data, err := os.ReadFile("/proc/self/auxv")
	if c.record("elf.proc_auxv", nil, err) {
		aux := make(map[uint64]uint64)
		for v := data; len(v) >= 16; v = v[16:] {
			k := binary.LittleEndian.Uint64(v)
			if k == 0 {
				break
			}
			aux[k] = binary.LittleEndian.Uint64(v[8:])
		}
		c.record("elf.program_headers", aux[3] != 0 && aux[4] == 56 && aux[5] != 0, nil)
		c.record("elf.page_size", aux[6], nil)
		c.record("elf.entry", aux[9] != 0, nil)
		c.record("elf.identity", aux[11] == uint64(unix.Getuid()) && aux[12] == uint64(unix.Geteuid()) && aux[13] == uint64(unix.Getgid()) && aux[14] == uint64(unix.Getegid()), nil)
		c.record("elf.clock_ticks", aux[17], nil)
		c.record("elf.random", aux[25] != 0, nil)
		c.record("elf.rseq_size", aux[27], nil)
		c.record("elf.rseq_align", aux[28], nil)
		c.record("elf.execfn", aux[31] != 0, nil)
		c.record("elf.terminator", len(data) >= 16 && bytes.Equal(data[len(data)-16:], make([]byte, 16)), nil)
	}
	var buf [512]byte
	n, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_AUXV, 0, 0, 0, 0, 0)
	c.record("elf.auxv_capacity", n, syscallError(errno))
	n, _, errno = unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_AUXV, uintptr(unsafe.Pointer(&buf)), uintptr(len(buf)), 0, 0, 0)
	if c.record("elf.get_auxv", n, syscallError(errno)) {
		c.record("elf.auxv_consistent", len(data) > 0 && bytes.HasPrefix(buf[:], data), nil)
	}
	_, _, errno = unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_AUXV, 0, 1, 0, 0, 0)
	c.record("elf.auxv_null", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_AUXV, 0, 0, 1, 0, 0)
	c.record("elf.auxv_flags", nil, syscallError(errno))
	if runtime.GOARCH == "amd64" {
		var base uint64
		_, _, errno = unix.Syscall(158, 0x1003, uintptr(unsafe.Pointer(&base)), 0)
		c.record("x86.fs_present", base != 0, syscallError(errno))
		_, _, errno = unix.Syscall(158, 0x1004, 0, 0)
		c.record("x86.gs_null", nil, syscallError(errno))
		n, _, errno = unix.Syscall(158, 0x1011, 0, 0)
		c.record("x86.get_cpuid", n, syscallError(errno))
	}
}

func (c checks) restartableSequences() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var area [192]byte
	// The kernel retains the pointer between registration and unregistration.
	var pin runtime.Pinner
	pin.Pin(&area)
	defer pin.Unpin()
	off := -uintptr(unsafe.Pointer(&area[0])) & 63
	sig := uintptr(0xd428bc00)
	if runtime.GOARCH == "amd64" {
		sig = 0x53053053
	}
	for _, tc := range []struct {
		name         string
		size, offset uintptr
	}{
		{"short", 31, 0},
		{"legacy", 32, 32},
		{"unaligned_v2", 33, 32},
		{"v2", 33, 0},
		{"extended", 64, 0},
	} {
		p := &area[off+tc.offset]
		_, _, errno := unix.Syscall6(unix.SYS_RSEQ, uintptr(unsafe.Pointer(p)), tc.size, 0, sig, 0, 0)
		if !c.record("rseq."+tc.name, nil, syscallError(errno)) {
			continue
		}
		if tc.name == "v2" {
			c.invoke("rseq_slice_yield.ok.registered", unix.SYS_RSEQ_SLICE_YIELD)
		}
		_, _, errno = unix.Syscall6(unix.SYS_RSEQ, uintptr(unsafe.Pointer(p)), tc.size, 0, sig, 0, 0)
		c.record("rseq."+tc.name+"_busy", nil, syscallError(errno))
		_, _, errno = unix.Syscall6(unix.SYS_RSEQ, uintptr(unsafe.Pointer(p)), tc.size, 1, sig, 0, 0)
		if !c.record("rseq."+tc.name+"_unregister", nil, syscallError(errno)) {
			panic("failed to unregister probe rseq area")
		}
		c.record("rseq."+tc.name+"_reset", binary.LittleEndian.Uint64(area[off+tc.offset:]) == 0xffffffff00000000, nil)
	}
}
