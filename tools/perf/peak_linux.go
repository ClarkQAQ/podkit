package main

import "golang.org/x/sys/unix"

func peakRSS() uint64 {
	var u unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return uint64(u.Maxrss) * 1024
}
func translated() bool { return false }
