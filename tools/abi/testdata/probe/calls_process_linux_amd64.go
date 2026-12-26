package main

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func vforkExit() int64

//go:nosplit
func limitedFork(vfork bool, limit uint64) (uintptr, syscall.Errno) {
	pid, _, err := syscall.RawSyscall(unix.SYS_FORK, 0, 0, 0)
	if pid != 0 || err != 0 {
		return pid, err
	}
	rlim := [2]uint64{limit, limit}
	_, _, err = syscall.RawSyscall6(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_NPROC, uintptr(unsafe.Pointer(&rlim)), 0, 0, 0)
	if err == 0 {
		_, _, err = syscall.RawSyscall(unix.SYS_SETUID, 65534, 0, 0)
	}
	if err != 0 {
		syscall.RawSyscall(unix.SYS_EXIT, 250, 0, 0)
	}
	if vfork {
		if ret := vforkExit(); ret < 0 {
			err = syscall.Errno(-ret)
		}
	} else {
		pid, _, err = syscall.RawSyscall(unix.SYS_FORK, 0, 0, 0)
		if pid == 0 {
			syscall.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
		}
	}
	syscall.RawSyscall(unix.SYS_EXIT, uintptr(err), 0, 0)
	for {
	}
}

func init() {
	registerMountSuite(func(c checks, _ string) {
		for _, name := range []string{"fork", "vfork"} {
			for i, label := range []string{"error.zero_limit", "edge.one_limit"} {
				pid, e := limitedFork(name == "vfork", uint64(i))
				c.childResult(name+"."+label, pid, e, false)
			}
		}
	})
	registerSuite(func(c checks, _ string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		pid, err := spawnProbe(unix.SYS_FORK, 0, 0, [6]uintptr{unix.SYS_EXIT, 71})
		c.childResult("fork.ok.exit", pid, err, true)
		ret := vforkExit()
		if ret < 0 {
			c.record("sys.vfork.ok.exit", nil, unix.Errno(-ret))
		} else {
			c.childResult("vfork.ok.exit", uintptr(ret), 0, true)
		}
		pid, err = spawnProbe(unix.SYS_FORK, 0, 0, [6]uintptr{unix.SYS_URETPROBE})
		c.childResult("uretprobe.error.direct", pid, err, false)
		pid, err = spawnProbe(unix.SYS_FORK, 0, 0, [6]uintptr{unix.SYS_URETPROBE, ^uintptr(0), ^uintptr(0), ^uintptr(0)})
		c.childResult("uretprobe.edge.ignored_arguments", pid, err, false)
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, unix.SIGUSR1)
		defer signal.Stop(ch)
		// Exclude Go preemption signals as a source of EINTR.
		var previous uint64
		mask := ^(uint64(1) << (unix.SIGUSR1 - 1))
		_, _, errno := unix.Syscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&mask)), uintptr(unsafe.Pointer(&previous)), 8, 0, 0)
		if !c.record("signal.pause_mask", nil, syscallError(errno)) {
			return
		}
		defer unix.Syscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&previous)), 0, 8, 0, 0)
		c.record("signal.pause_verified", c.pauseSignal(ch, "pause.ok.interrupted"), nil)
		c.record("signal.pause_edge_verified", c.pauseSignal(ch, "pause.edge.ignored_arguments", ^uintptr(0), 1, 2), nil)
	})
}

func (c checks) pauseSignal(ch <-chan os.Signal, key string, args ...uintptr) bool {
	pid, tid := unix.Getpid(), unix.Gettid()
	quit, done := make(chan struct{}), make(chan bool)
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		sent := false
		for {
			select {
			case <-quit:
				done <- sent
				return
			case <-ticker.C:
				if unix.Tgkill(pid, tid, unix.SIGUSR1) == nil {
					sent = true
				}
			}
		}
	}()
	_, errno := c.invoke(key, unix.SYS_PAUSE, args...)
	close(quit)
	return <-done && errno == unix.EINTR && receivedUSR1(ch)
}
