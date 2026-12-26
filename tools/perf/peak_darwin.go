package main

import "golang.org/x/sys/unix"

func peakRSS() uint64 {
	var u unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return uint64(u.Maxrss)
}
func translated() bool {
	v, _ := unix.SysctlUint32("sysctl.proc_translated")
	return v == 1
}
