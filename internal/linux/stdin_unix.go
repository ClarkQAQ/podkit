//go:build darwin || linux

package linux

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func stdinEvents(src *os.File) uint16 {
	fds := []unix.PollFd{{Fd: int32(src.Fd()), Events: unix.POLLIN}}
	unix.Poll(fds, 0)
	// Darwin reports POLLNVAL for /dev/null. A read can return EOF immediately.
	if fds[0].Revents&unix.POLLNVAL != 0 {
		return unix.POLLIN
	}
	return uint16(fds[0].Revents)
}

func stdinAvailable(src *os.File) int {
	req := uint(0x541b) // Linux FIONREAD
	if runtime.GOOS == "darwin" {
		req = 0x4004667f // _IOR('f', 127, int)
	}
	n, _ := unix.IoctlGetInt(int(src.Fd()), req)
	return n
}
