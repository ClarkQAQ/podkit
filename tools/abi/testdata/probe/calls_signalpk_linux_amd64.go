package main

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Shared only between the probing parent and the forked signal handler.
type pkFrame struct {
	offset, size, xcr0, mode                                uint64
	keyMask, before, after                                  uint64
	sp, flags, handlerPKRU, fp                              uint64
	magic, extended, features, xstateSize, present, trailer uint64
	savedPKRU, restoredPKRU                                 uint64
}

const (
	pkOriginal = iota
	pkModified
	pkClearBit
	pkLegacy
	pkNull
	pkInvalid
	pkSmallStack
)

var signalPKData uintptr

func signalPKEntry() (handler, restorer uintptr, offset, size, xcr0 uint32)
func signalPKRoundtrip(state uintptr) uint32

// Only the child replaces Go's signal handler and alternate stack.
// It must not enter the Go scheduler between fork and exit.
//
//go:nosplit
func signalPKChild(info *pkFrame, mode int) (uintptr, syscall.Errno) {
	handler, restorer, offset, size, xcr0 := signalPKEntry()
	info.offset, info.size, info.xcr0, info.mode = uint64(offset), uint64(size), uint64(xcr0), uint64(mode)
	pid, _, errno := syscall.RawSyscall(unix.SYS_FORK, 0, 0, 0)
	if errno != 0 || pid != 0 {
		return pid, errno
	}
	act := [4]uintptr{}
	_, _, errno = syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGSEGV), uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0)
	if errno == 0 {
		key, _, e := syscall.RawSyscall(unix.SYS_PKEY_ALLOC, 0, 2, 0)
		errno = e
		if errno == 0 {
			info.keyMask = uint64(3 << (2 * key))
			info.before = uint64(readPKRU())
			// The XSAVE scratch area occupies the last 3072 bytes of page one.
			if offset >= 576 && offset <= 3072-8 && size == 8 && xcr0&(1<<9) != 0 {
				info.restoredPKRU = uint64(signalPKRoundtrip(signalPKData + 1024))
			}
		}
	}
	if errno == 0 {
		alt := [3]uintptr{signalPKData + 4096, 0, 64 << 10}
		if mode == pkSmallStack {
			alt[2] = 2048
		}
		_, _, errno = syscall.RawSyscall(unix.SYS_SIGALTSTACK, uintptr(unsafe.Pointer(&alt)), 0, 0)
	}
	if errno == 0 {
		act = [4]uintptr{handler, 0x0c000004, restorer, 0} // SA_ONSTACK | SA_RESTORER | SA_SIGINFO
		_, _, errno = syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGUSR2), uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0)
	}
	if errno == 0 {
		mask := ^(uint64(1) << (unix.SIGUSR2 - 1))
		_, _, errno = syscall.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&mask)), 0, 8, 0, 0)
	}
	if errno == 0 {
		self, _, _ := syscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)
		_, _, errno = syscall.RawSyscall(unix.SYS_TGKILL, self, self, uintptr(unix.SIGUSR2))
		info.after = uint64(readPKRU())
	}
	syscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	for {
	}
}

func init() {
	registerSuite(func(c checks, _ string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		buf, err := unix.Mmap(-1, 0, 4096+(64<<10), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
		if !c.record("pkey.signal.map", nil, err) {
			return
		}
		defer unix.Munmap(buf)
		signalPKData = uintptr(unsafe.Pointer(&buf[0]))
		info := (*pkFrame)(unsafe.Pointer(&buf[0]))
		for mode, name := range []string{"original", "modified", "clear", "legacy", "null", "invalid", "small_stack"} {
			clear(buf[:4096])
			pid, e := signalPKChild(info, mode)
			c.childResult("rt_sigreturn.edge.pkru_"+name, pid, e, false)
			if mode == pkOriginal {
				// Compare x87, SSE and PKRU independently of optional CPU features such as AVX.
				const features = 1 | 2 | 1<<9
				c.record("pkey.signal.cpuid", []uint64{info.offset, info.size, info.xcr0 & features}, nil)
				c.record("pkey.signal.frame", []uint64{info.sp, info.flags, info.fp}, nil)
				c.record("pkey.signal.xstate", []uint64{info.magic, info.extended, info.features & features, info.xstateSize, info.present & features, info.trailer}, nil)
				c.record("pkey.signal.xsave_roundtrip", []uint64{info.before, info.restoredPKRU}, nil)
			}
			c.record("pkey.signal."+name, []uint64{info.before, info.handlerPKRU, info.savedPKRU, info.after}, nil)
		}
	})
}
