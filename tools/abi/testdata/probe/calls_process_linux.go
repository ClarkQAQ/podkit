package main

import (
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c.childCalls()
		c.releaseDyingChild()
		c.restartSleep()
	})
}

// No Go runtime services can be used in a fork child. The child only makes
// raw system calls and reports the result through its wait status.
//
//go:nosplit
func spawnProbe(nr, arg, size uintptr, call [6]uintptr) (uintptr, syscall.Errno) {
	pid, _, err := syscall.RawSyscall6(nr, arg, size, 0, 0, 0, 0)
	if pid != 0 || err != 0 {
		return pid, err
	}
	var action [4]uintptr
	switch call[0] {
	case unix.SYS_EXIT_GROUP:
		if call[2] != 0 {
			_, _, err = syscall.RawSyscall6(unix.SYS_PTRACE, unix.PTRACE_TRACEME, 0, 0, 0, 0, 0)
			if err == 0 {
				self, _, _ := syscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)
				syscall.RawSyscall(unix.SYS_KILL, self, uintptr(unix.SIGSTOP), 0)
			}
		}
	case unix.SYS_SETSID:
		if call[1] == 2 {
			syscall.RawSyscall(unix.SYS_SETPGID, 0, 0, 0)
		} else if call[1] != 0 {
			syscall.RawSyscall(unix.SYS_SETSID, 0, 0, 0)
		}
	case unix.SYS_RT_SIGRETURN:
		syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGSEGV), uintptr(unsafe.Pointer(&action)), 0, 8, 0, 0)
		invalidSignalFrame(call[1])
	case 335: // x86-64 uretprobe outside a trampoline
		syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGILL), uintptr(unsafe.Pointer(&action)), 0, 8, 0, 0)
	}
	n, _, err := syscall.RawSyscall6(call[0], call[1], call[2], call[3], call[4], call[5], 0)
	if (call[0] == unix.SYS_SET_TID_ADDRESS || call[0] == unix.SYS_SETSID) && err == 0 {
		tid, _, _ := syscall.RawSyscall(unix.SYS_GETTID, 0, 0, 0)
		if n != tid {
			err = unix.ERANGE
		}
	}
	syscall.RawSyscall(unix.SYS_EXIT, uintptr(err), 0, 0)
	for {
	}
}

// The invalid-frame test must run with a known unmapped stack pointer.
func invalidSignalFrame(sp uintptr)

// PTRACE_EVENT_EXIT holds the dying child between group exit and exit_mm.
func (c checks) releaseDyingChild() {
	page, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if !c.record("release.map", nil, err) {
		return
	}
	defer unix.Munmap(page)
	page[0] = 42
	pid, e := spawnProbe(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, [6]uintptr{unix.SYS_EXIT_GROUP, 23, 1})
	if !c.record("release.clone", nil, syscallError(e)) {
		return
	}
	status, err := waitChild(pid)
	if !c.record("release.trace", status.Stopped(), err) || !status.Stopped() {
		return
	}
	child := int(pid)
	defer func() {
		if status.Stopped() {
			if unix.PtraceCont(child, 0) != nil {
				unix.Kill(child, unix.SIGKILL)
			}
			status, err = waitChild(pid)
		}
		c.record("release.exit", status.ExitStatus(), err)
	}()
	fd, err := unix.PidfdOpen(child, 0)
	if !c.record("release.pidfd", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.invoke("process_mrelease.edge.stopped", unix.SYS_PROCESS_MRELEASE, uintptr(fd))
	if !c.record("sys.ptrace.ok.traceexit", nil, unix.PtraceSetOptions(child, unix.PTRACE_O_TRACEEXIT)) ||
		!c.record("release.continue", nil, unix.PtraceCont(child, 0)) {
		return
	}
	status, err = waitChild(pid)
	if !c.record("release.event", status.TrapCause(), err) || status.TrapCause() != unix.PTRACE_EVENT_EXIT {
		return
	}
	msg, err := unix.PtraceGetEventMsg(child)
	c.record("sys.ptrace.ok.exit_status", msg, err)
	peek := func(key string) {
		var data [8]byte
		_, err := unix.PtracePeekData(child, uintptr(unsafe.Pointer(&page[0])), data[:])
		c.record("sys.ptrace.edge."+key, data[0], err)
	}
	peek("before_release")
	c.invoke("process_mrelease.ok.dying", unix.SYS_PROCESS_MRELEASE, uintptr(fd))
	peek("after_release")
	c.invoke("process_mrelease.edge.repeat", unix.SYS_PROCESS_MRELEASE, uintptr(fd))
	c.record("release.parent_page", page[0], nil)
}

func waitChild(pid uintptr) (unix.WaitStatus, error) {
	var status unix.WaitStatus
	for {
		p, err := unix.Wait4(int(pid), &status, 0, nil)
		if err == unix.EINTR {
			continue
		}
		if err == nil && p != int(pid) {
			return status, unix.ECHILD
		}
		return status, err
	}
}

func (c checks) childResult(name string, pid uintptr, errno syscall.Errno, rawStatus bool) {
	if errno != 0 {
		c.record("child."+name, nil, errno)
		return
	}
	status, err := waitChild(pid)
	if !c.record("sys.wait4.ok."+name, err == nil, err) {
		return
	}
	if status.Signaled() {
		c.record("sys."+name, "signal="+status.Signal().String(), nil)
	} else if rawStatus {
		c.record("sys."+name, status.ExitStatus(), nil)
	} else if status.ExitStatus() == 250 {
		c.record("child."+name+".setup", 250, nil)
	} else {
		c.record("sys."+name, status.ExitStatus(), syscallError(unix.Errno(status.ExitStatus())))
	}
}

func (c checks) childCalls() {
	const child = uintptr(unix.SIGCHLD)
	const bad = ^uintptr(0)
	pid, errno := spawnProbe(unix.SYS_CLONE, child, 0, [6]uintptr{unix.SYS_EXIT, 42})
	if c.record("sys.clone.ok.child", pid > 0, syscallError(errno)) {
		var info [32]int32
		_, _, err := unix.Syscall6(unix.SYS_WAITID, unix.P_PID, pid, uintptr(unsafe.Pointer(&info)), unix.WEXITED|unix.WNOWAIT, 0, 0)
		c.record("sys.waitid.ok.peek", [4]int32{info[0], info[2], info[4] - int32(pid), info[6]}, syscallError(err))
		if fd, err := unix.PidfdOpen(int(pid), 0); err == nil {
			c.invoke("process_mrelease.edge.zombie", unix.SYS_PROCESS_MRELEASE, uintptr(fd), 0)
			unix.Close(fd)
		}
		c.childResult("exit.ok.code", pid, errno, true)
	}
	c.invoke("clone.error.thread", unix.SYS_CLONE, unix.CLONE_THREAD)
	c.invoke("clone.edge.sighand", unix.SYS_CLONE, unix.CLONE_SIGHAND)
	var args [11]uint64
	args[4] = uint64(child)
	pid, errno = spawnProbe(unix.SYS_CLONE3, uintptr(unsafe.Pointer(&args)), 64, [6]uintptr{unix.SYS_EXIT_GROUP, 0x1ff})
	if c.record("sys.clone3.ok.minimum", pid > 0, syscallError(errno)) {
		c.childResult("exit_group.edge.truncated", pid, errno, true)
	}
	c.invoke("waitid.error.no_children", unix.SYS_WAITID, unix.P_ALL, 0, 0, unix.WEXITED|unix.WNOHANG)
	c.invoke("waitid.edge.no_events", unix.SYS_WAITID, unix.P_ALL, 0, 0, unix.WNOHANG)
	c.invoke("wait4.error.flags", unix.SYS_WAIT4, bad, 0, 0x100)
	c.invoke("wait4.edge.min_pid", unix.SYS_WAIT4, 1<<31, 0, unix.WNOHANG)
	c.invoke("ptrace.error.missing", unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, 1<<30)
	c.invoke("ptrace.edge.self", unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(unix.Getpid()))
	c.invoke("restart_syscall.error.no_restart", unix.SYS_RESTART_SYSCALL)
	c.evidence("rt_sigreturn", "ok", "signal.delivered")
	c.invoke("execve.error.null", unix.SYS_EXECVE)
	c.invoke("execveat.error.flags", unix.SYS_EXECVEAT, bad, 0, 0, 0, 1<<31)
	empty := byte(0)
	c.invoke("execve.edge.empty", unix.SYS_EXECVE, uintptr(unsafe.Pointer(&empty)))
	c.invoke("execveat.edge.empty_fd", unix.SYS_EXECVEAT, bad, uintptr(unsafe.Pointer(&empty)), 0, 0, unix.AT_EMPTY_PATH)
	path, _ := unix.BytePtrFromString(os.Args[0])
	arg, _ := unix.BytePtrFromString("--abi-child")
	argv := [3]*byte{path, arg, nil}
	fd, _ := unix.Open(os.Args[0], unix.O_PATH, 0)
	if fd >= 0 {
		defer unix.Close(fd)
	}
	var tid int32
	for _, tc := range []struct {
		name   string
		call   [6]uintptr
		status bool
	}{
		{"exit.edge.truncated", [6]uintptr{unix.SYS_EXIT, 0x101}, true},
		{"exit_group.ok.code", [6]uintptr{unix.SYS_EXIT_GROUP, 9}, true},
		{"setsid.ok.new", [6]uintptr{unix.SYS_SETSID}, false},
		{"setsid.error.repeat", [6]uintptr{unix.SYS_SETSID, 1}, false},
		{"setsid.edge.group_leader", [6]uintptr{unix.SYS_SETSID, 2}, false},
		{"sched_yield.edge.child", [6]uintptr{unix.SYS_SCHED_YIELD}, false},
		{"setpgid.ok.new", [6]uintptr{unix.SYS_SETPGID}, false},
		{"set_tid_address.ok.tid", [6]uintptr{unix.SYS_SET_TID_ADDRESS, uintptr(unsafe.Pointer(&tid))}, false},
		{"set_tid_address.edge.null", [6]uintptr{unix.SYS_SET_TID_ADDRESS}, false},
		{"ptrace.ok.traceme", [6]uintptr{unix.SYS_PTRACE}, false},
		{"rt_sigreturn.error.bad_stack", [6]uintptr{unix.SYS_RT_SIGRETURN, 1}, false},
		{"rt_sigreturn.edge.unmapped", [6]uintptr{unix.SYS_RT_SIGRETURN}, false},
		{"execve.ok.self", [6]uintptr{unix.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&argv))}, false},
		{"execveat.ok.empty_path", [6]uintptr{unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(&empty)), uintptr(unsafe.Pointer(&argv)), 0, unix.AT_EMPTY_PATH}, false},
	} {
		pid, e := spawnProbe(unix.SYS_CLONE, child, 0, tc.call)
		c.childResult(tc.name, pid, e, tc.status)
	}
	runtime.KeepAlive(argv)
}

//go:nosplit
func sleepingChild(fd int) (uintptr, syscall.Errno) {
	pid, _, err := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
	if pid != 0 || err != 0 {
		return pid, err
	}
	ts := unix.Timespec{Nsec: 200000000}
	var ready byte
	syscall.RawSyscall(unix.SYS_WRITE, uintptr(fd), uintptr(unsafe.Pointer(&ready)), 1)
	_, _, err = syscall.RawSyscall(unix.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
	if err == 0 {
		_, _, err = syscall.RawSyscall(unix.SYS_RESTART_SYSCALL, 0, 0, 0)
	}
	syscall.RawSyscall(unix.SYS_EXIT, uintptr(err), 0, 0)
	for {
	}
}

func (c checks) restartSleep() {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return
	}
	defer unix.Close(pipe[0])
	pid, e := sleepingChild(pipe[1])
	unix.Close(pipe[1])
	if !c.record("restart.child", nil, syscallError(e)) {
		return
	}
	var b [1]byte
	n, err := unix.Read(pipe[0], b[:])
	if err != nil || n != 1 {
		waitChild(pid)
		return
	}
	time.Sleep(10 * time.Millisecond)
	if err := unix.Kill(int(pid), unix.SIGSTOP); err != nil {
		waitChild(pid)
		return
	}
	var status unix.WaitStatus
	for {
		_, err = unix.Wait4(int(pid), &status, unix.WUNTRACED, nil)
		if err != unix.EINTR {
			break
		}
	}
	c.record("sys.restart_syscall.edge.stopped", status.Stopped() && status.StopSignal() == unix.SIGSTOP, err)
	unix.Kill(int(pid), unix.SIGCONT)
	if err == nil && status.Stopped() {
		c.childResult("restart_syscall.ok.after_sleep", pid, 0, false)
	}
}
