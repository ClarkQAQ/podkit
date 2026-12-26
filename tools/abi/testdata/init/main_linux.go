// Minimal init for Linux reference runs under QEMU.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "run" || os.Args[1] == "mount-profile") {
		// Keep PID 1 privileged so it can power down after the probes.
		args := []string{"/probe"}
		var keep uint64
		if os.Args[1] == "mount-profile" {
			mask, err := strconv.ParseUint(os.Getenv("PODKIT_ABI_MOUNT_CAPS"), 10, 64)
			must(err)
			keep = mask
			args = append(args, "mount-profile")
		}
		runtime.LockOSThread()
		must(unix.Setgroups([]int{0}))
		for cap := uintptr(0); ; cap++ {
			if keep&(uint64(1)<<cap) != 0 {
				continue
			}
			err := unix.Prctl(unix.PR_CAPBSET_DROP, cap, 0, 0, 0)
			if err == unix.EINVAL {
				break
			}
			must(err)
		}
		must(unix.Exec("/probe", args, []string{"HOME=/", "TMPDIR=/tmp"}))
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
	probe := func(mode, marker string) {
		cmd := exec.Command("/init", mode)
		if mode == "mount-profile" {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Cloneflags: unix.CLONE_NEWNS}
		}
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		must(err)
		fmt.Printf("\n%s-START\n%s\n%s-END\n", marker, out, marker)
	}
	probe("run", "PODKIT")
	if os.Getenv("PODKIT_ABI_MOUNT_CAPS") != "" {
		probe("mount-profile", "PODKIT-MOUNTS")
	}
}
