package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the disposable reference and PodKit kernels run this suite. No
// reboot, image load, module insertion or swap activation is requested.
func init() {
	registerMountSuite(func(c checks, dir string) {
		const bad = ^uintptr(0)
		c.invoke("reboot.error.magic", unix.SYS_REBOOT, 0, 0, 0)
		c.invoke("reboot.edge.command", unix.SYS_REBOOT, 0xfee1dead, 672274793, 0xffffffff)
		for _, cmd := range []struct {
			label string
			value uintptr
		}{{"disable", 0}, {"enable", 0x89abcdef}} {
			c.invoke("reboot.ok.cad_"+cmd.label, unix.SYS_REBOOT, 0xfee1dead, 672274793, cmd.value)
			data, err := os.ReadFile("/proc/sys/kernel/ctrl-alt-del")
			c.record("sys.reboot.edge.cad_"+cmd.label, string(data), err)
		}
		c.invoke("kexec_load.error.count", unix.SYS_KEXEC_LOAD, 0, 17, 0, 0)
		c.invoke("kexec_load.edge.invalid_arch", unix.SYS_KEXEC_LOAD, 0, 0, 0, 0xffff0000)
		c.invoke("kexec_load.ok.unload_empty", unix.SYS_KEXEC_LOAD, 0, 0, 0, 0)
		c.invoke("kexec_file_load.error.flags", unix.SYS_KEXEC_FILE_LOAD, bad, bad, 0, 0, bad)
		c.invoke("kexec_file_load.edge.invalid_fd", unix.SYS_KEXEC_FILE_LOAD, bad, bad, 0, 0, 0)
		c.invoke("kexec_file_load.ok.unload_empty", unix.SYS_KEXEC_FILE_LOAD, bad, bad, 0, 0, 1)
		c.invoke("init_module.error.short", unix.SYS_INIT_MODULE, 0, 63, 0)
		c.invoke("init_module.edge.header", unix.SYS_INIT_MODULE, 0, 64, 0)
		c.invoke("finit_module.error.flags", unix.SYS_FINIT_MODULE, bad, 0, 8)
		c.invoke("finit_module.edge.invalid_fd", unix.SYS_FINIT_MODULE, bad)
		c.invoke("delete_module.error.invalid_name", unix.SYS_DELETE_MODULE, 0)
		var empty byte
		c.invoke("delete_module.edge.empty_name", unix.SYS_DELETE_MODULE, uintptr(unsafe.Pointer(&empty)))
		var header [64]byte
		copy(header[:], "\x7fELF")
		c.invoke("init_module.error.malformed_elf", unix.SYS_INIT_MODULE, uintptr(unsafe.Pointer(&header)), 64, uintptr(unsafe.Pointer(&empty)))
		c.invalidKernelFiles(dir)
		path, _ := unix.BytePtrFromString(dir + "/absent")
		for _, tc := range []struct {
			name string
			nr   uintptr
		}{{"swapon", unix.SYS_SWAPON}, {"swapoff", unix.SYS_SWAPOFF}} {
			c.invoke(tc.name+".error.bad_path", tc.nr, 0)
			c.invoke(tc.name+".edge.missing", tc.nr, uintptr(unsafe.Pointer(path)))
		}
	})
}

func (c checks) invalidKernelFiles(dir string) {
	name := dir + "/invalid-image"
	defer unix.Unlink(name)
	for _, tc := range []struct {
		label string
		path  string
		size  int
	}{
		{"directory", dir, -1},
		{"empty", name, 0},
		{"short", name, 63},
		{"zero_page", name, unix.Getpagesize()},
	} {
		if tc.size >= 0 {
			err := os.WriteFile(tc.path, make([]byte, tc.size), 0600)
			if !c.record("control.write."+tc.label, nil, err) {
				return
			}
		}
		fd, err := unix.Open(tc.path, unix.O_RDONLY, 0)
		if !c.record("control.open."+tc.label, nil, err) {
			return
		}
		c.invoke("finit_module.error."+tc.label, unix.SYS_FINIT_MODULE, uintptr(fd), 0, 0)
		unix.Close(fd)
		path, _ := unix.BytePtrFromString(tc.path)
		c.invoke("swapon.edge."+tc.label, unix.SYS_SWAPON, uintptr(unsafe.Pointer(path)), 0)
		c.invoke("swapoff.edge."+tc.label, unix.SYS_SWAPOFF, uintptr(unsafe.Pointer(path)))
	}
	if fd, err := unix.Open(name, unix.O_RDWR, 0); err == nil {
		c.invoke("finit_module.edge.writable", unix.SYS_FINIT_MODULE, uintptr(fd))
		unix.Close(fd)
	}
}
