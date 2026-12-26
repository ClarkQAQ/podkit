package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func peakRSS() uint64 {
	type counters struct {
		Size, PageFaultCount uint32
		PeakWorkingSetSize   uintptr
		Other                [7]uintptr
	}
	var c counters
	c.Size = uint32(unsafe.Sizeof(c))
	query := windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")
	query.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c)), uintptr(c.Size))
	return uint64(c.PeakWorkingSetSize)
}
func translated() bool { return false }
