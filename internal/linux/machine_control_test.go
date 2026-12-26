package linux

import (
	"bytes"
	"testing"
)

func checkX86SystemCall(t *testing.T, p *task, want int64, n uint64, args ...uint64) {
	t.Helper()
	p.X86.R[0] = n
	var input [6]uint64
	copy(input[:], args)
	for i, reg := range []int{7, 6, 2, 10, 8, 9} {
		p.X86.R[reg] = input[i]
	}
	p.dispatchX86(p.PC)
	if got := int64(p.X86.R[0]); got != want || p.waiting {
		t.Fatalf("amd64 syscall %d %x: got %d waiting=%t, want %d", n, args, got, p.waiting, want)
	}
}

func TestMachineControlPermissions(t *testing.T) {
	// Each request must be rejected before dereferencing an invalid pointer,
	// validating reboot magic or looking up a nonexistent module descriptor.
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			p := cpuGroup(t, Options{Platform: platform, Interpret: true}).tasks[1]
			check := func(want int64, arm, amd uint64, args ...uint64) {
				t.Helper()
				if p.isX86() {
					checkX86SystemCall(t, p, want, amd, args...)
				} else {
					checkCall(t, p, want, arm, args...)
				}
			}
			const bad = ^uint64(0)
			for _, uid := range []uint32{0, 1000} {
				p.UID = uid
				p.Put64(0x1000, 0x20080522)
				check(0, 90, 125, 0x1000, 0x1100)
				if p.Uint64(0x1100) != 0 || p.Uint64(0x110c) != 0 || !bytes.Contains(p.virtual("/proc/self/status"), []byte("CapEff:\t0000000000000000\n")) {
					t.Fatalf("uid %d has nonempty capabilities", uid)
				}
				check(-1, 104, 246, 0, bad, bad, bad)
				check(-1, 105, 175, bad, 0, bad)
				check(-1, 106, 176, bad, bad)
				check(-1, 142, 169, 0, 0, 0, 0)
				check(-1, 142, 169, 0xfee1dead, 0x28121969, 0x1234567, 0)
				check(-1, 224, 167, bad, 0)
				check(-1, 224, 167, bad, 1<<32|0x7ffff)
				check(-22, 224, 167, bad, 1<<19)
				check(-22, 224, 167, bad, bad)
				check(-1, 225, 168, bad)
				check(-1, 273, 313, bad, bad, bad)
				check(-1, 294, 320, bad, bad, bad, bad, bad)
				if p.Fault != 0 || p.Exited || p.Pending != 0 {
					t.Fatalf("machine control changed guest state: fault=%x exited=%t pending=%x", p.Fault, p.Exited, p.Pending)
				}
			}
		})
	}
}

func TestX86PortPermissions(t *testing.T) {
	p := cpuGroup(t, Options{Platform: "linux/amd64", Interpret: true}).tasks[1]
	for _, level := range []uint64{1, 2, 3} {
		checkX86SystemCall(t, p, -1, 172, level)
	}
	checkX86SystemCall(t, p, -22, 172, 4)
	checkX86SystemCall(t, p, 0, 172, 1<<32)
	checkX86SystemCall(t, p, -22, 173, 0, 0, 1)
	checkX86SystemCall(t, p, -22, 173, 65535, 2, 1)
	checkX86SystemCall(t, p, -22, 173, ^uint64(0), 2, 0)
	checkX86SystemCall(t, p, -1, 173, 0, 65536, 1)
	checkX86SystemCall(t, p, -1, 173, 65535, 1, ^uint64(0))
	checkX86SystemCall(t, p, 0, 173, 0, 65536, 0)
	checkX86SystemCall(t, p, 0, 173, 65535, 1, 1<<32)
}

func TestX86ProbeOutsideTrampoline(t *testing.T) {
	for _, handler := range []uint64{0, 1, 0x1000} {
		k := cpuGroup(t, Options{Platform: "linux/amd64", Interpret: true})
		p := k.tasks[1]
		checkX86SystemCall(t, p, -71, 336)
		if p.Pending != 0 {
			t.Fatal("uprobe raised a signal")
		}
		p.setAction(4, [4]uint64{handler})
		if handler > 1 {
			p.Mask = 8
		}
		checkX86SystemCall(t, p, -1, 335)
		if p.Mask&8 != 0 || p.Actions[4][0] != 0 || p.Pending&8 == 0 || len(p.SignalQueue[4]) != 1 || p.SignalQueue[4][0].Code != 128 {
			t.Fatal("invalid uretprobe failed to force SIGILL")
		}
		p.deliver()
		if !p.Exited || p.Signal != 4 || p.ExitCode != 132 {
			t.Fatalf("exit %d signal %d", p.ExitCode, p.Signal)
		}
	}

	// An unblocked handler receives SI_KERNEL at the syscall return address.
	p := cpuGroup(t, Options{Platform: "linux/amd64", Interpret: true}).tasks[1]
	p.X86.R[4], p.X86.RIP = 8192, 0x200
	p.syncX86()
	p.setAction(4, [4]uint64{0x400, 0x4000004, 0x600})
	checkX86SystemCall(t, p, -1, 335)
	p.deliver()
	if p.Exited || p.PC != 0x400 || p.X86.R[7] != 4 || p.Uint64(p.X86.R[6]+8) != 128 || p.Uint64(p.X86.R[2]+168) != 0x200 {
		t.Fatal("uretprobe signal handler context")
	}
}

func TestPrivilegedControlValidation(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1<<capSysAdmin | 1<<capSysModule | 1<<capSysBoot
	const bad = ^uint64(0)
	checkCall(t, p, -22, 142, 0, 0, 0)
	checkCall(t, p, -22, 142, 0xfee1dead, 672274793, bad)
	checkCall(t, p, 0, 142, 0xfee1dead, 672274793, 0)
	if string(p.virtual("/proc/sys/kernel/ctrl-alt-del")) != "0\n" {
		t.Fatal("CAD still enabled")
	}
	p = restoreIPC(t, p).tasks[p.ID]
	if string(p.virtual("/proc/sys/kernel/ctrl-alt-del")) != "0\n" {
		t.Fatal("lost CAD state")
	}
	checkCall(t, p, 0, 142, 0xfee1dead, 672274793, 0x89abcdef)
	checkCall(t, p, 0, 104, 0, 0, 0, 0)
	checkCall(t, p, -22, 104, 0, 17, 0, 0)
	checkCall(t, p, -14, 104, 0, 1, 0, 0)
	checkCall(t, p, 0, 294, bad, bad, 0, 0, 1)
	checkCall(t, p, -9, 294, bad, bad, 0, 0, 0)
	checkCall(t, p, -22, 294, bad, bad, 0, 0, bad)
	checkCall(t, p, -8, 105, 0, 63)
	checkCall(t, p, -14, 105, 0, 64)
	checkCall(t, p, -9, 273, bad, 0, 0)
	checkCall(t, p, -22, 273, bad, 0, 8)
	checkCall(t, p, -2, 106, 0x1000)
	checkCall(t, p, -14, 106, 0)
	p.Write(0x1000, []byte("/tmp/missing-swap\x00"))
	for _, nr := range []uint64{224, 225} {
		checkCall(t, p, -2, nr, 0x1000)
		checkCall(t, p, -14, nr, 0)
	}
}

func TestInvalidKernelFiles(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1<<capSysAdmin | 1<<capSysModule
	const name = "/tmp/bad-image"
	p.Write(0x1000, []byte(name+"\x00"))
	p.Write(0x1100, []byte("\x7fELF"))
	checkCall(t, p, -8, 105, 0x1100, 64)
	for _, tc := range []struct {
		size int
		want int64
	}{{0, -22}, {63, -8}, {4096, -8}, {8192, -8}} {
		if err := p.fs().WriteFile(name, make([]byte, tc.size), 0600); err != nil {
			t.Fatal(err)
		}
		fd := p.open(name, 0, 0)
		if fd < 0 {
			t.Fatalf("open: %d", fd)
		}
		checkCall(t, p, tc.want, 273, uint64(fd))
		writer := p.open(name, 1, 0)
		if writer < 0 {
			t.Fatalf("open writer: %d", writer)
		}
		checkCall(t, p, -9, 273, uint64(writer))
		checkCall(t, p, -26, 273, uint64(fd))
		checkCall(t, p, 0, 57, uint64(writer))
		checkCall(t, p, 0, 57, uint64(fd))
		checkCall(t, p, -22, 224, 0x1000)
		checkCall(t, p, -22, 225, 0x1000)
	}
}
