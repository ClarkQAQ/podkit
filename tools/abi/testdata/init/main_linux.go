// Minimal init for Linux reference runs under QEMU.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "run" {
		// Match PodKit's root identity without effective capabilities.
		// Keep PID 1 privileged so it can power down after the probe.
		runtime.LockOSThread()
		must(unix.Setgroups([]int{0}))
		for cap := uintptr(0); ; cap++ {
			err := unix.Prctl(unix.PR_CAPBSET_DROP, cap, 0, 0, 0)
			if err == unix.EINVAL {
				break
			}
			must(err)
		}
		must(unix.Exec("/probe", []string{"/probe"}, []string{"HOME=/", "TMPDIR=/tmp"}))
		return
	}
	defer unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	for _, m := range [][2]string{{"proc", "/proc"}, {"sysfs", "/sys"}, {"devtmpfs", "/dev"}, {"tmpfs", "/tmp"}} {
		must(unix.Mount(m[0], m[1], m[0], 0, ""))
	}
	for _, path := range []string{"/proc/version", "/proc/sys/kernel/unprivileged_bpf_disabled", "/proc/cmdline"} {
		if data, err := os.ReadFile(path); err == nil {
			fmt.Printf("%s %s", path, data)
		}
	}
	cmd := exec.Command("/init", "run")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	must(err)
	fmt.Printf("\nPODKIT-START\n%s\nPODKIT-END\n", out)
}
