package linux

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var peekNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")

func stdinAvailable(src *os.File) int {
	fd := src.Fd()
	var available uint32
	ok, _, _ := peekNamedPipe.Call(fd, 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
	if ok == 0 {
		return -1
	}
	return int(available)
}

func stdinEvents(src *os.File) uint16 {
	if kind, _ := windows.GetFileType(windows.Handle(src.Fd())); kind != windows.FILE_TYPE_PIPE {
		return 1
	}
	switch stdinAvailable(src) {
	case -1:
		return 16
	case 0:
		return 0
	default:
		return 1
	}
}
