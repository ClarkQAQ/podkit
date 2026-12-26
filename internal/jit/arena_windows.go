package jit

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var flush = windows.NewLazySystemDLL("kernel32.dll").NewProc("FlushInstructionCache")

func (c *Cache) dual(size int) bool {
	h, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_EXECUTE_READWRITE, 0, uint32(size), nil)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	rx, err := windows.MapViewOfFile(h, windows.FILE_MAP_READ|windows.FILE_MAP_EXECUTE, 0, 0, uintptr(size))
	if err != nil {
		return false
	}
	rw, err := windows.MapViewOfFile(h, windows.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		windows.UnmapViewOfFile(rx)
		return false
	}
	c.arena = unsafe.Slice((*byte)(unsafe.Pointer(rx)), size)
	c.writer = unsafe.Slice((*byte)(unsafe.Pointer(rw)), size)
	return true
}

func (c *Cache) allocate(size int) error {
	if c.dual(size) {
		return nil
	}
	p, err := windows.VirtualAlloc(0, uintptr(size), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return err
	}
	c.arena = unsafe.Slice((*byte)(unsafe.Pointer(p)), size)
	return nil
}

func install(dst, src []byte) bool {
	p := uintptr(unsafe.Pointer(&dst[0]))
	size := uintptr(len(dst))

	var old uint32
	if windows.VirtualProtect(p, size, windows.PAGE_READWRITE, &old) != nil {
		return false
	}
	copy(dst, src)
	if windows.VirtualProtect(p, size, windows.PAGE_EXECUTE_READ, &old) != nil {
		return false
	}
	ok, _, _ := flush.Call(uintptr(windows.CurrentProcess()), p, size)
	return ok != 0
}

func (c *Cache) release() {
	if c.writer != nil {
		windows.UnmapViewOfFile(uintptr(unsafe.Pointer(&c.writer[0])))
		windows.UnmapViewOfFile(uintptr(unsafe.Pointer(&c.arena[0])))
		return
	}
	_ = windows.VirtualFree(uintptr(unsafe.Pointer(&c.arena[0])), 0, windows.MEM_RELEASE)
}
