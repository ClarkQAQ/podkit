package podkit

import "golang.org/x/sys/unix"

func init() {
	if translated, _ := unix.SysctlUint32("sysctl.proc_translated"); translated == 1 {
		hostPlatform = LinuxARM64
	}
}
