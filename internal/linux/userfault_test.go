package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

// A second thread uses real guest loads/stores against the registering task's
// address space. Each instruction is followed by a syscall to end its block.
func faultThread(t *testing.T, p *task, platform string) *task {
	t.Helper()
	p.Platform = platform
	q := &task{Kernel: p.Kernel, Space: p.Space, ctx: p.ctx, taskState: taskState{ID: 2, Group: 1}}
	p.tasks[2] = q
	if !p.Map(0x5000, 4096, 5, false) {
		t.Fatal("map code")
	}
	if q.isX86() {
		q.X86 = &x86.CPU{RFLAGS: 0x202}
		p.Load(0x5000, []byte{0x48, 0x8b, 7, 0x0f, 5})
		p.Load(0x5010, []byte{0x48, 0x89, 7, 0x0f, 5})
	} else {
		p.Load(0x5000, []byte{0x20, 0, 0x40, 0xf9, 1, 0, 0, 0xd4})
		p.Load(0x5010, []byte{0x20, 0, 0, 0xf9, 1, 0, 0, 0xd4})
		if !p.Interpret {
			var err error
			q.engine, err = p.translations.Engine()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	return q
}

func faultAccess(q *task, addr, value uint64, write bool) uint64 {
	q.PC = 0x5000
	if write {
		q.PC = 0x5010
	}
	if q.isX86() {
		q.X86.R[7], q.X86.R[0] = addr, value
	} else {
		q.X[1], q.X[0] = addr, value
	}
	q.runSerial(1)
	if q.isX86() {
		return q.X86.R[0]
	}
	return q.X[0]
}

func setupUserFault(t *testing.T, p *task, flags, features uint64) {
	t.Helper()
	checkCall(t, p, 0, 282, flags)
	p.words(0x1000, 0xaa, features, 0)
	checkCall(t, p, 0, 29, 0, uffdAPI, 0x1000)
	if p.Uint64(0x1008)&features != features || p.Uint64(0x1010) != 1<<63|3 {
		t.Fatal("negotiated API")
	}
	checkCall(t, p, 0x6000, 222, 0x6000, 8192, 3, 0x22, ^uint64(0))
	p.words(0x1000, 0x6000, 8192, 3)
	checkCall(t, p, 0, 29, 0, uffdRegister, 0x1000)
	if p.Uint64(0x1018) != 0x5c {
		t.Fatal("range operations")
	}
}

func TestUserfaultDeliveryAndRetry(t *testing.T) {
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		t.Run(platform, func(t *testing.T) {
			p := notificationTask(t)
			q := faultThread(t, p, platform)
			setupUserFault(t, p, nonblock|1|cloexec, uffdThread|uffdExact|uffdFlagWP)
			checkCall(t, p, 1, 25, 0, 1)
			checkCall(t, p, 1, 20, 0)
			p.words(0x1200, 1<<31|1, 0xabcd)
			checkCall(t, p, 0, 21, 1, 1, 0, 0x1200)
			checkCall(t, p, -11, 63, 0, 0x1300, 32)
			faultAccess(q, 0x6030, 0, false)
			if !q.suspended() || q.PC != 0x5000 || p.PageAt(0x6000).Data != nil {
				t.Fatal("missing page was committed")
			}
			checkCall(t, p, 1, 22, 1, 0x1400, 1, 0)
			checkCall(t, p, -22, 63, 0, 0x1300, 31)
			checkCall(t, p, 32, 63, 0, 0x1300, 64)
			if p.Uint64(0x1300) != 0x12 || p.Uint64(0x1308) != 0 || p.Uint64(0x1310) != 0x6030 || p.Uint64(0x1318) != 2 {
				t.Fatal("read event")
			}
			p.Put64(0x2030, 0x1234)
			p.words(0x1000, 0x6000, 0x2000, 4096, 1)
			checkCall(t, p, 0, 29, 0, uffdCopy, 0x1000)
			if !q.suspended() || p.Uint64(0x1020) != 4096 {
				t.Fatal("DONTWAKE ignored")
			}
			checkCall(t, p, -17, 29, 0, uffdCopy, 0x1000)
			if int64(p.Uint64(0x1020)) != -17 {
				t.Fatal("COPY error not stored")
			}
			p.words(0x1000, 0x6000, 4096)
			checkCall(t, p, 0, 29, 0, uffdWake, 0x1000)
			if q.suspended() || faultAccess(q, 0x6030, 0, false) != 0x1234 {
				t.Fatal("copy retry")
			}
			for i := range 16 {
				faultAccess(q, 0x6030, uint64(i), true)
			}
			if p.Uint64(0x6030) != 15 || p.stats.Native == 0 {
				t.Fatal("store did not reach native execution")
			}
			p.words(0x1000, 0x6000, 4096, 1)
			checkCall(t, p, 0, 29, 0, uffdProtect, 0x1000)
			view := p.View()
			if view.Pointer(0x6030, 8, true) != 0 || view.Write(0x6030, []byte{0}) {
				t.Fatal("parallel write bypass")
			}
			faultAccess(q, 0x6030, 16, true)
			if !q.suspended() || q.PC != 0x5010 || p.Uint64(0x6030) != 15 {
				t.Fatal("stale writable TLB")
			}
			checkCall(t, p, 1, 22, 1, 0x1400, 1, 0)
			checkCall(t, p, 32, 63, 0, 0x1300, 32)
			if p.Uint64(0x1308) != 3 || p.Uint64(0x1310) != 0x6030 {
				t.Fatal("write protection event")
			}
			p.words(0x1000, 0x6000, 4096, 0)
			checkCall(t, p, 0, 29, 0, uffdProtect, 0x1000)
			faultAccess(q, 0x6030, 16, true)
			if q.suspended() || p.Uint64(0x6030) != 16 {
				t.Fatal("write retry")
			}
			faultAccess(q, 0x7000, 42, true)
			checkCall(t, p, 32, 63, 0, 0x1300, 32)
			if p.Uint64(0x1308) != 1 {
				t.Fatal("missing write flags")
			}
			p.words(0x1000, 0x7000, 4096, 0)
			checkCall(t, p, 0, 29, 0, uffdZero, 0x1000)
			if q.suspended() || p.Uint64(0x1018) != 4096 || p.Uint64(0x7000) != 0 {
				t.Fatal("zero retry")
			}
			checkCall(t, p, 0, 233, 0x7000, 4096, 4)
			faultAccess(q, 0x7000, 0, false)
			if !q.suspended() {
				t.Fatal("discard failed to rearm fault")
			}
			checkCall(t, p, 0, 29, 0, uffdUnregister, 0x1000)
			if q.suspended() || p.ready(0, 1) != 0 {
				t.Fatal("unregister did not wake")
			}
		})
	}
}

func TestUserfaultRegistration(t *testing.T) {
	p := notificationTask(t)
	p.UID = 42
	checkCall(t, p, -1, 282, 0)
	checkCall(t, p, -22, 282, 3)
	checkCall(t, p, 0, 282, 1)
	if p.ready(0, 1) != 8 {
		t.Fatal("poll before API")
	}
	checkCall(t, p, -22, 63, 0, 0x1000, 32)
	checkCall(t, p, -22, 29, 0, uffdRegister, 0x1000)
	p.words(0x1000, 0xaa, 1<<9, 0)
	checkCall(t, p, -22, 29, 0, uffdAPI, 0x1000)
	if p.Uint64(0x1000) != 0 {
		t.Fatal("API rejection")
	}
	checkCall(t, p, 0, 57, 0)
	setupUserFault(t, p, 1, 0)
	if p.ready(0, 1) != 8 {
		t.Fatal("blocking poll")
	}
	checkBlocked(t, p, 63, 0, 0x1000, 32)
	p.words(0x1000, 0x6001, 4096, 1)
	checkCall(t, p, -22, 29, 0, uffdRegister, 0x1000)
	checkCall(t, p, -14, 29, 0, uffdWake, 0)
	checkCall(t, p, -22, 29, 0, 0xc020aa07, 0x1000)
	p.words(0x1000, 0x6000, 4096, 4)
	checkCall(t, p, -22, 29, 0, uffdRegister, 0x1000)
	if p.Put64(0x6000, 3) || p.handlePageFault(true) {
		t.Fatal("user-only monitor accepted kernel access")
	}
	child := p.Fork()
	defer child.Release()
	if !child.Put64(0x6000, 1) || p.PageAt(0x6000).Data != nil {
		t.Fatal("inherited registration")
	}
	q := faultThread(t, p, "linux/arm64")
	faultAccess(q, 0x6020, 0, false)
	checkCall(t, p, 32, 63, 0, 0x1100, 32)
	if p.Uint64(0x1110) != 0x6000 || p.Uint64(0x1118) != 0 {
		t.Fatal("default event fields")
	}
	checkCall(t, p, 1, 23, 0)
	checkCall(t, p, 0, 57, 0)
	if !q.suspended() {
		t.Fatal("dup released fault")
	}
	checkCall(t, p, 0, 57, 1)
	if q.suspended() || !p.Put64(0x6000, 7) {
		t.Fatal("close did not release registration")
	}
}

func TestSecretMemory(t *testing.T) {
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			p := notificationTask(t)
			q := faultThread(t, p, platform)
			checkCall(t, p, -95, 453, 0, 4096, 1)
			checkCall(t, p, -22, 447, 1)
			checkCall(t, p, 0, 447, cloexec)
			checkCall(t, p, 1, 25, 0, 1)
			checkCall(t, p, -22, 222, 0x6000, 4096, 3, 2, 0)
			checkCall(t, p, 0x6000, 222, 0x6000, 8192, 3, 1, 0)
			checkCall(t, p, 0, 46, 0, 8192)
			checkCall(t, p, -22, 46, 0, 8192)
			checkCall(t, p, 0, 80, 0, 0x1000)
			if p.Uint64(0x1030) != 8192 {
				t.Fatal("stat size")
			}
			checkCall(t, p, -22, 63, 0, 0x1000, 8)
			checkCall(t, p, -22, 64, 0, 0x1000, 8)
			checkCall(t, p, 0x8000, 222, 0x8000, 4096, 3, 1, 0)
			checkCall(t, p, 0, 57, 0)
			q.Limits = map[uint64][2]uint64{8: {4096, 4096}}
			faultAccess(q, 0x6018, 0x1234, true)
			if faultAccess(q, 0x8018, 0, false) != 0x1234 || *p.secretCharges[p.UID] != 1 {
				t.Fatal("backing or charging")
			}
			if p.Put64(0x6018, 33) || p.Read(0x8018, make([]byte, 8)) || p.Pointer(0x6018, 8, false) != 0 {
				t.Fatal("kernel accessed secret")
			}
			checkCall(t, p, 8, 278, 0x6020, 8, 0)
			q.Actions[7][0] = 0x1100
			faultAccess(q, 0x7000, 3, true)
			if q.Pending&(1<<6) == 0 || q.PC != 0x5010 || q.SignalQueue[7][0].PID != 0x7000 {
				t.Fatal("lock limit should fault with SIGBUS")
			}
			child := p.Fork()
			checkCall(t, p, 0, 215, 0x6000, 3*memory.PageSize)
			if *p.secretCharges[p.UID] != 1 {
				t.Fatal("child alias released early")
			}
			child.UserMode = true
			if child.Uint64(0x6018) != 0x1234 {
				t.Fatal("child data lost")
			}
			child.Release()
			if *p.secretCharges[p.UID] != 0 {
				t.Fatal("last mapping did not release charge")
			}
		})
	}
}

func TestSecretMemoryUserCopy(t *testing.T) {
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			p := notificationTask(t)
			q := faultThread(t, p, platform)
			checkCall(t, p, 0, 447, 0)
			checkCall(t, p, 0, 46, 0, 8192)
			checkCall(t, p, 0x6000, 222, 0x6000, 12288, 3, 1, 0)
			checkCall(t, p, 0x9000, 222, 0x9000, 4096, 1, 1, 0)
			checkCall(t, p, 0, 233, 0x6000, 4096, 3)
			checkCall(t, p, -22, 233, 0x6000, 4096, 22)
			checkCall(t, p, -22, 233, 0x6000, 4096, 23)
			checkCall(t, p, -12, 228, 0x6000, 4096)
			checkCall(t, p, -12, 284, 0x6000, 4096, 1)
			checkCall(t, p, -14, 278, 0x9000, 8, 0)
			if *p.secretCharges[p.UID] != 0 {
				t.Fatal("prefault or failed copy charged a page")
			}

			q.Limits = map[uint64][2]uint64{8: {4096, 4096}}
			faultSyscall(q, 278, 318, 0x6000, 1, 0)
			if q.X[0] != 1 || *p.secretCharges[p.UID] != 1 {
				t.Fatal("getrandom did not fault in the secret page")
			}
			faultSyscall(q, 278, 318, 0x6fff, 2, 0)
			if q.X[0] != 1 {
				t.Fatal("missing short copy before lock limit")
			}
			for _, addr := range []uint64{0x7000, 0x8000} {
				faultSyscall(q, 278, 318, addr, 1, 0)
				if int64(q.X[0]) != -14 || q.Pending != 0 || q.PageAt(addr).Data != nil {
					t.Fatal("kernel fault should return EFAULT without SIGBUS")
				}
			}
			if p.Read(0x6000, make([]byte, 1)) || p.Put64(0x6000, 7) {
				t.Fatal("user copy escaped syscall")
			}

			checkCall(t, p, 0, 59, 0x1100, nonblock)
			p.Put64(0x1200, 0x12345678)
			checkCall(t, p, 8, 64, 2, 0x1200, 8)
			checkCall(t, p, 8, 63, 1, 0x6000, 8)
			checkCall(t, p, 8, 64, 2, 0x9000, 8)
			checkCall(t, p, 8, 63, 1, 0x1300, 8)
			if p.Uint64(0x1300) != 0x12345678 || *p.secretCharges[p.UID] != 1 {
				t.Fatal("copy through read-only alias lost data or charged twice")
			}
		})
	}
}

func TestSecretMemoryPinning(t *testing.T) {
	p := notificationTask(t)
	q := faultThread(t, p, "linux/arm64")
	checkCall(t, p, 0, 447, 0)
	checkCall(t, p, 0, 46, 0, 4096)
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 1, 0)
	p.words(0x1000, 0x6000, 8)
	p.words(0x1010, 0x1200, 8)
	p.Put64(0x1200, 42)
	checkCall(t, p, 8, 270, 1, 0x1000, 1, 0x1010, 1)
	p.Put64(0x1200, 0)
	checkCall(t, p, 8, 271, 1, 0x1000, 1, 0x1010, 1)
	if p.Uint64(0x1200) != 42 {
		t.Fatal("process_vm local copy lost data")
	}
	checkCall(t, p, -14, 98, 0x6000, 1|futexRobustUnlock, 1, 0, 0x1200)
	checkCall(t, p, 8, 271, 1, 0x1000, 1, 0x1010, 1)
	if p.Uint64(0x1200) != 42 {
		t.Fatal("shared robust unlock changed unpinnable memory")
	}
	checkCall(t, p, -14, 98, 0x6000, 0, 1)
	checkCall(t, p, -14, 98, 0x6000, 1, 1)
	checkCall(t, p, -11, 98, 0x6000, 128, 1)
	checkCall(t, p, 0, 98, 0x6000, 129, 1)
	for _, pid := range []uint64{1, 2} {
		checkCall(t, p, -14, 270, pid, 0x1010, 1, 0x1000, 1)
		checkCall(t, p, -14, 271, pid, 0x1010, 1, 0x1000, 1)
	}
	q.Ptrace = &traceState{Tracer: 1, Stop: 5}
	checkCall(t, p, -5, 117, 2, 2, 0x6000, 0x1200)
	checkCall(t, p, -5, 117, 5, 2, 0x6000, 7)
	checkCall(t, p, 0, 59, 0x1100, nonblock)
	checkCall(t, p, -14, 75, 2, 0x1000, 1, 2)
	checkCall(t, p, 8, 64, 2, 0x1200, 8)
	checkCall(t, p, 8, 75, 1, 0x1000, 1, 2)
	p.words(0x1020, 0x5ffc, 8)
	checkCall(t, p, 4, 75, 2, 0x1020, 1, 2)
	checkCall(t, p, 4, 270, 1, 0x1010, 1, 0x1020, 1)
	checkCall(t, p, 3, 425, 4, 0x2000)
	checkCall(t, p, -14, 427, 3, 0, 0x1000, 1)
	checkCall(t, p, 0, 427, 3, 0, 0x1010, 1)
}

func TestUserfaultSignalsAndRangeChanges(t *testing.T) {
	p := notificationTask(t)
	q := faultThread(t, p, "linux/arm64")
	checkCall(t, p, -1, 282, nonblock)
	setupUserFault(t, p, 1|nonblock, uffdSigbus)
	q.Actions[7][0] = 0x1100
	faultAccess(q, 0x6138, 0, false)
	if q.Pending&(1<<6) == 0 || q.SignalQueue[7][0].PID != 0x6138 || p.ready(0, 1) != 0 || q.suspended() {
		t.Fatal("SIGBUS mode queued an event or lost the address")
	}
	checkCall(t, p, 0, 57, 0)
	checkCall(t, p, 0, 215, 0x6000, 8192)
	setupUserFault(t, p, 1|nonblock, uffdFlagWP|uffdUnpopulated)
	p.words(0x1000, 0x6000, 8192, 2)
	checkCall(t, p, 0, 29, 0, uffdRegister, 0x1000)
	p.words(0x1000, 0x6000, 8192, 1)
	checkCall(t, p, 0, 29, 0, uffdProtect, 0x1000)
	faultAccess(q, 0x6000, 123, true)
	checkCall(t, p, 32, 63, 0, 0x1100, 32)
	if p.Uint64(0x1108) != 3 || !q.suspended() || p.PageAt(0x6000).Data != nil {
		t.Fatal("unpopulated WP")
	}
	checkCall(t, p, 0, 215, 0x6000, 4096)
	if q.suspended() {
		t.Fatal("munmap did not release the wait")
	}
	faultAccess(q, 0x7000, 123, true)
	if !q.suspended() || p.ready(0, 1) != 1 {
		t.Fatal("neighbor lost registration")
	}
	q.signal(15)
	if q.suspended() || q.waiting || p.ready(0, 1) != 0 || q.PC != 0x5010 {
		t.Fatal("signal did not cancel fault wait at the faulting PC")
	}
	faultAccess(q, 0x7000, 123, true)
	checkCall(t, p, 0x7000, 222, 0x7000, 4096, 3, 0x32, ^uint64(0))
	if q.suspended() || p.ready(0, 1) != 0 || !p.Put64(0x7000, 1) {
		t.Fatal("MAP_FIXED retained a stale registration")
	}
}

func TestSecretMemoryRemapFault(t *testing.T) {
	p := notificationTask(t)
	q := faultThread(t, p, "linux/amd64")
	q.Actions[7][0] = 0x1100
	checkCall(t, p, 0, 447, 0)
	checkCall(t, p, 0, 46, 0, 4096)
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 1, 0)
	checkCall(t, p, 0, 57, 0)
	faultAccess(q, 0x6000, 42, true)
	checkCall(t, p, 0x9000, 216, 0x6000, 4096, 8192, 3, 0x9000)
	if faultAccess(q, 0x9000, 0, false) != 42 || p.Put64(0x9000, 43) {
		t.Fatal("remap lost secret backing")
	}
	faultAccess(q, 0xa000, 0, false)
	if q.Pending&(1<<6) == 0 || q.SignalQueue[7][0].PID != 0xa000 {
		t.Fatal("access beyond secret file should raise SIGBUS")
	}
}

// The ordinary guest can only open USER_MODE_ONLY. Exercise the kernel-fault
// retry path separately without granting the guest any extra capabilities.
func faultSyscall(q *task, arm, amd, a, b, c uint64) {
	if q.X86 != nil {
		q.PC = 0x5003
		r := &q.X86.R
		r[0], r[7], r[6], r[2] = amd, a, b, c
	} else {
		q.PC = 0x5004
		q.X[8], q.X[0], q.X[1], q.X[2] = arm, a, b, c
	}
	q.runSerial(1)
}

func TestUserfaultPipeReadRetry(t *testing.T) {
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			p := notificationTask(t)
			q := faultThread(t, p, platform)
			q.fds, q.clo = p.fds, p.clo
			setupUserFault(t, p, nonblock|1, 0)
			checkCall(t, p, 0, 59, 0x1100, nonblock)
			p.Put64(0x2000, 0x1234)
			checkCall(t, p, 2, 64, 2, 0x2000, 2)
			faultSyscall(q, 63, 0, 1, 0x6000, 2)
			if q.suspended() || int64(q.X[0]) != -14 || p.ready(1, 1) != 1 {
				t.Fatal("failed copyout consumed pipe data")
			}
			p.fds[0].uffd.userOnly = false
			faultSyscall(q, 63, 0, 1, 0x6000, 2)
			if !q.suspended() || p.ready(1, 1) != 1 {
				t.Fatal("kernel fault consumed pipe data")
			}
			checkCall(t, p, 32, 63, 0, 0x1100, 32)
			p.words(0x1000, 0x6000, 4096, 0)
			checkCall(t, p, 0, 29, 0, uffdZero, 0x1000)
			q.runSerial(1)
			if q.waiting || q.X[0] != 2 || p.Uint64(0x6000) != 0x1234 {
				t.Fatalf("pipe retry returned %d data=%x", int64(q.X[0]), p.Uint64(0x6000))
			}
			checkCall(t, p, -11, 63, 1, 0x2000, 2)
		})
	}
}

func TestUserfaultBPFReplay(t *testing.T) {
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			p := notificationTask(t)
			q := faultThread(t, p, platform)
			q.fds, q.clo = p.fds, p.clo
			setupUserFault(t, p, nonblock|1, uffdFlagWP)
			p.fds[0].uffd.userOnly = false
			bpfAttributes(p, bpfHash, 4, 0)
			checkCall(t, p, 1, 280, bpfCreate, 0x1000, 44)
			m := p.fds[1].bpf
			p.words(0x3000, 1|2<<32)
			p.words(0x3100, 11, 22)
			p.words(0x2000, 0, 0x2800, 0x3000, 0x3100, 2|1<<32, 0, 0)
			checkCall(t, p, 0, 280, bpfUpdateBatch, 0x2000, 56)
			p.words(0x1000, 0x6000, 4096, 0)
			checkCall(t, p, 0, 29, 0, uffdZero, 0x1000)
			p.Put32(0x6ffc, 1)
			p.Put64(0x2010, 0x6ffc)
			faultSyscall(q, 280, 321, bpfDeleteBatch, 0x2000, 56)
			if !q.suspended() || len(m.Values) != 2 || p.Uint64(0x2020) != 2|1<<32 {
				t.Fatal("second key fault left a partially committed delete")
			}
			checkCall(t, p, 32, 63, 0, 0x1100, 32)
			p.Put32(0x4000, 2)
			p.words(0x1000, 0x7000, 0x4000, 4096, 0)
			checkCall(t, p, 0, 29, 0, uffdCopy, 0x1000)
			q.runSerial(1)
			if q.waiting || q.X[0] != 0 || len(m.Values) != 0 || p.Uint64(0x2020) != 2|1<<32 {
				t.Fatal("batch delete did not retry both keys")
			}
			checkCall(t, p, 0, 280, bpfUpdateBatch, 0x2000, 56)
			p.words(0x1000, 0x6000, 4096, 1)
			checkCall(t, p, 0, 29, 0, uffdProtect, 0x1000)
			p.Put64(0x2018, 0x6000)
			faultSyscall(q, 280, 321, bpfLookupDeleteBatch, 0x2000, 56)
			if !q.suspended() || len(m.Values) != 2 || p.Uint64(0x2020) != 2|1<<32 {
				t.Fatal("copyout fault lost hash entries or the request count")
			}
			p.words(0x1000, 0x6000, 4096, 0)
			checkCall(t, p, 0, 29, 0, uffdProtect, 0x1000)
			q.runSerial(1)
			if q.waiting || int64(q.X[0]) != -2 || len(m.Values) != 0 || p.Uint64(0x2020) != 2|1<<32 || p.Uint64(0x6000)+p.Uint64(0x6008) != 33 {
				t.Fatal("batch did not resume lookup and deletion")
			}
		})
	}
}
