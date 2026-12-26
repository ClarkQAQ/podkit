package vfs

import "syscall"

func hostTimes(s *syscall.Stat_t) (int64, int64) { return s.Atimespec.Nano(), s.Ctimespec.Nano() }
