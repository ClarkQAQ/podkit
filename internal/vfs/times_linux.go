package vfs

import "syscall"

func hostTimes(s *syscall.Stat_t) (int64, int64) { return s.Atim.Nano(), s.Ctim.Nano() }
