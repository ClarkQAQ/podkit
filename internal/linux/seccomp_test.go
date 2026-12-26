package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/x86"
)

func putFilter(p *task, insns ...filterInsn) {
	p.words(0x1000, uint64(len(insns)), 0x1100)
	for i, v := range insns {
		p.Put64(0x1100+uint64(i*8), uint64(v.Op)|uint64(v.True)<<16|uint64(v.False)<<24|uint64(v.K)<<32)
	}
}

func TestSeccompGuestABI(t *testing.T) {
	for _, tc := range []struct {
		name     string
		arch, nr uint32
	}{{"arm64", 0xc00000b7, 172}, {"amd64", 0xc000003e, 39}} {
		t.Run(tc.name, func(t *testing.T) {
			p := notificationTask(t)
			if tc.nr == 39 {
				p.X86 = &x86.CPU{}
			}
			putFilter(p, filterInsn{Op: 0x20, K: 4}, filterInsn{Op: 0x15, K: tc.arch, False: 5},
				filterInsn{Op: 0x20}, filterInsn{Op: 0x15, K: tc.nr, False: 3},
				filterInsn{Op: 0x20, K: 60}, filterInsn{Op: 0x15, K: 0x12345678, False: 1},
				filterInsn{Op: 6, K: scErrno | 13}, filterInsn{Op: 6, K: scAllow})
			checkCall(t, p, -13, 277, 1, 0, 0x1000)
			checkCall(t, p, 0, 167, 38, 1)
			checkCall(t, p, 0, 167, 22, 2, 0x1000)
			checkCall(t, p, 2, 167, 21)
			checkCall(t, p, -22, 277, 0)
			args := [6]uint64{5: 0x1234567800000000}
			nr := uint64(tc.nr)
			if v, deny := p.filterCall(nr, 0x4000, args); !deny || v != -13 {
				t.Fatal(v, deny)
			}
			if _, deny := p.filterCall(nr+1, 0x4000, args); deny {
				t.Fatal("unrelated call rejected")
			}
			if p.X86 != nil {
				p.X86Call, p.X86.R[9] = nr, args[5]
				p.callX86(0x4000, nil)
				if int64(p.X86.R[0]) != -13 {
					t.Fatalf("raw x86 syscall returned %d", p.X86.R[0])
				}
			}
			putFilter(p, filterInsn{Op: 6, K: scErrno | 7})
			checkCall(t, p, 0, 277, 1, 0, 0x1000)
			if v, deny := p.filterCall(nr, 0, args); !deny || v != -7 {
				t.Fatal(v, deny)
			}
			putFilter(p, filterInsn{Op: 6, K: scAllow})
			checkCall(t, p, 0, 277, 1, 0, 0x1000)
			if v, deny := p.filterCall(nr, 0, args); !deny || v != -7 {
				t.Fatal(v, deny)
			}
		})
	}
}

func TestSeccompVerifier(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -14, 277, 1, 0, 0)
	checkCall(t, p, -22, 277, 0, 0, 1)
	checkCall(t, p, -22, 277, 2, 1, 0)
	checkCall(t, p, 0, 277, 3, 0, 0x1200)
	if p.Uint64(0x1200) != 0x4000180050 {
		t.Fatal("notification sizes")
	}
	p.Put32(0x1200, scAllow)
	checkCall(t, p, 0, 277, 2, 0, 0x1200)
	p.Put32(0x1200, scAllow+1)
	checkCall(t, p, -95, 277, 2, 0, 0x1200)
	p.NoNewPrivs = true
	for _, v := range []filterInsn{{Op: 0x20, K: 2}, {Op: 0x20, K: 64}, {Op: 0x34}, {Op: 0x64, K: 32}, {Op: 0x05, K: ^uint32(0)}, {Op: 0x15, True: 1}, {Op: 0x02, K: 16}, {Op: 0x60}, {Op: 0xffff}} {
		putFilter(p, v, filterInsn{Op: 6, K: scAllow})
		checkCall(t, p, -22, 277, 1, 0, 0x1000)
	}
	putFilter(p, filterInsn{Op: 0x15, True: 1}, filterInsn{Op: 2}, filterInsn{Op: 0x60}, filterInsn{Op: 0x16})
	checkCall(t, p, -22, 277, 1, 0, 0x1000)
	putFilter(p, filterInsn{Op: 0x80}, filterInsn{Op: 2}, filterInsn{Op: 0x61}, filterInsn{K: scErrno}, filterInsn{Op: 0x0c}, filterInsn{Op: 0x16})
	checkCall(t, p, 0, 277, 1, 0, 0x1000)
	if v, deny := p.filterCall(0, 0, [6]uint64{}); !deny || v != -64 {
		t.Fatal(v, deny)
	}
}

func TestSeccompThreadSync(t *testing.T) {
	p := notificationTask(t)
	q := *p
	q.ID = 2
	p.tasks[q.ID] = &q
	p.NoNewPrivs = true
	putFilter(p, filterInsn{Op: 6, K: scAllow})
	checkCall(t, p, 0, 277, 1, 1, 0x1000)
	if !q.NoNewPrivs || len(q.SeccompFilters) != 1 {
		t.Fatal("thread sync")
	}
	checkCall(t, &q, 0, 277, 1, 0, 0x1000)
	checkCall(t, p, 2, 277, 1, 1, 0x1000)
	checkCall(t, p, -3, 277, 1, 17, 0x1000)
	if len(p.SeccompFilters) != 1 {
		t.Fatal("failed sync mutated caller")
	}
}

func TestSeccompListenerSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.NoNewPrivs = true
	putFilter(p, filterInsn{Op: 6, K: scNotify})
	checkCall(t, p, -22, 277, 1, 9, 0x1000)
	checkCall(t, p, 0, 277, 1, 8, 0x1000)
	checkCall(t, p, -16, 277, 1, 8, 0x1000)
	if !p.clo[0] {
		t.Fatal("listener is not close-on-exec")
	}
	args := [6]uint64{33, 44, 55}
	if _, blocked := p.filterCall(172, 0x1004, args); !blocked || !p.waiting || p.ready(0, 5) != 1 {
		t.Fatal("notification not queued")
	}
	k := restoreIPC(t, p)
	q := k.tasks[p.ID]
	if q.SeccompWait == nil || q.ready(0, 5) != 1 || len(q.SeccompFilters) != 1 {
		t.Fatal("wait state lost")
	}
	checkCall(t, q, -22, 29, 0, 0xc0502100, 0x1000)
	checkCall(t, q, 0, 29, 0, 0xc0502100, 0x1800)
	id := q.Uint64(0x1800)
	if id == 0 || q.Uint64(0x1808) != 1 || q.Uint64(0x1810) != 0xc00000b7000000ac || q.Uint64(0x1818) != 0x1004 || q.Uint64(0x1828) != 44 || q.ready(0, 5) != 4 {
		t.Fatal("wrong notification")
	}
	checkCall(t, q, 0, 29, 0, 0x40082102, 0x1800)
	q.words(0x1808, 123, 1<<32)
	checkCall(t, q, -22, 29, 0, 0xc0182101, 0x1800)
	q.words(0x1808, 123, 0)
	checkCall(t, q, 0, 29, 0, 0xc0182101, 0x1800)
	checkCall(t, q, -2, 29, 0, 0x40082102, 0x1800)
	if v, blocked := q.filterCall(172, 0x1004, args); v != 123 || !blocked {
		t.Fatal(v, blocked)
	}
	for i := range 2 {
		q.filterCall(172, 0x1004, args)
		checkCall(t, q, 0, 29, 0, 0xc0502100, 0x1900+uint64(i*256))
		if i == 0 {
			q.words(0x1908, 0, 1<<32)
			checkCall(t, q, 0, 29, 0, 0xc0182101, 0x1900)
			if _, blocked := q.filterCall(172, 0x1004, args); blocked {
				t.Fatal("continue")
			}
			q.clearSeccompWait()
		} else {
			checkCall(t, q, 1, 19, 0, 0)
			q.words(0x1a08, 1<<32|3, cloexec<<32|4)
			checkCall(t, q, 4, 29, 0, 0x40182103, 0x1a00)
			if v, blocked := q.filterCall(172, 0x1004, args); v != 4 || !blocked || !q.clo[4] || q.fds[4] != q.fds[1] {
				t.Fatal("addfd", v, blocked)
			}
		}
	}
	q.filterCall(172, 0x1004, args)
	checkCall(t, q, 0, 57, 0)
	if v, blocked := q.filterCall(172, 0x1004, args); v != -38 || !blocked {
		t.Fatal("listener close", v, blocked)
	}
}

func TestSeccompTracer(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			p := notificationTask(t)
			p.mu.Lock()
			defer p.mu.Unlock()
			p.Platform, p.Interpret, p.Stopped, p.next = "linux/"+arch, true, true, p.ID
			if arch == "amd64" {
				p.X86 = &x86.CPU{RFLAGS: 0x202}
			}
			checkCall(t, p, 2, 220, 17)
			q := p.tasks[2]
			defer q.exit(0, 0, nil)
			q.Stopped = false
			q.NoNewPrivs = true
			putFilter(q, filterInsn{Op: 6, K: scTrace | 0x1234})
			checkCall(t, q, 0, 277, 1, 0, 0x1000)
			if v, blocked := q.filterCall(0, 0, [6]uint64{}); !blocked || v != -38 {
				t.Fatal(v, blocked)
			}
			checkCall(t, p, 0, 117, 0x4206, 2, 0, ptraceSeccomp)
			q.PC = 0x3000
			code, nr := []byte{1, 0, 0, 0xd4}, uint64(172)
			if q.X86 != nil {
				code, nr = []byte{0x0f, 5}, 39
				q.X86.R[0] = nr
			} else {
				q.X[8] = nr
			}
			if !q.Protect(0x3000, 4096, 7) || !q.Write(0x3000, code) {
				t.Fatal("code")
			}
			q.tick()
			if q.Ptrace.Stop != 0x705 || q.Ptrace.Phase != 3 {
				t.Fatalf("missing seccomp stop %+v", q.Ptrace)
			}
			checkCall(t, p, 0, 117, 0x4201, 2, 0, 0x1200)
			checkCall(t, p, 84, 117, 0x420e, 2, 84, 0x1300)
			if p.Uint64(0x1200) != 0x1234 || p.Uint64(0x1350) != 0x1234 || p.Uint64(0x1318) != nr || p.Uint64(0x1308) != 0x3000+uint64(len(code)) {
				t.Fatal("stop metadata")
			}
			checkCall(t, p, 0, 117, 7, 2, 0, 0)
			q.tick()
			if q.X[0] != 2 || q.Ptrace.Stop != 0 || q.Ptrace.Pending || q.Ptrace.Recheck {
				t.Fatalf("resume returned %d %+v", q.X[0], q.Ptrace)
			}
		})
	}
}

func TestSeccompBlockedRead(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			p := notificationTask(t)
			p.Interpret = true
			p.Platform = "linux/" + arch
			p.NoNewPrivs = true
			checkCall(t, p, 0, 19, 0, 0)
			putFilter(p, filterInsn{Op: 6, K: scNotify})
			checkCall(t, p, 1, 277, 1, 8, 0x1000)
			const pc = 0x3000
			code := []byte{1, 0, 0, 0xd4}
			if arch == "amd64" {
				code = []byte{0x0f, 5}
				p.X86 = &x86.CPU{RFLAGS: 0x202}
			}
			if !p.Protect(pc, 4096, 7) || !p.Write(pc, code) {
				t.Fatal("code")
			}
			start := func() {
				p.PC = pc
				if p.X86 != nil {
					p.X86.R[0], p.X86.R[7], p.X86.R[6], p.X86.R[2] = 0, 0, 0x1800, 8
				} else {
					p.X[8], p.X[0], p.X[1], p.X[2] = 63, 0, 0x1800, 8
				}
				p.tick()
			}
			start()
			if !p.waiting || p.SeccompWait == nil {
				t.Fatal("not waiting")
			}
			if p.listenerIOCTL(p.fds[1].listener, 0xc0502100, 0x1300) != 0 {
				t.Fatal("recv")
			}
			p.words(0x1308, 0, 1<<32)
			if p.listenerIOCTL(p.fds[1].listener, 0xc0182101, 0x1300) != 0 {
				t.Fatal("continue")
			}
			for range 2 {
				p.tick()
				if !p.waiting || p.PC != pc || p.SeccompWait == nil || !p.SeccompWait.Continue || p.ready(1, 5) != 0 {
					t.Fatal("repeated notification")
				}
			}
			p.words(0x1700, 17)
			if p.syscall(64, [6]uint64{0, 0x1700, 8}) != 8 {
				t.Fatal("write")
			}
			p.tick()
			if p.waiting || p.PC != pc+uint64(len(code)) || p.SeccompWait != nil || p.Uint64(0x1800) != 17 {
				t.Fatal("read not retired")
			}
			start()
			if p.listenerIOCTL(p.fds[1].listener, 0xc0502100, 0x1400) != 0 {
				t.Fatal("new request")
			}
			p.interruptWait(false)
			if p.SeccompWait != nil || p.listenerIOCTL(p.fds[1].listener, 0x40082102, 0x1400) != -2 {
				t.Fatal("interrupted id still valid")
			}
		})
	}
}

func TestSeccompKillableWait(t *testing.T) {
	p := notificationTask(t)
	p.NoNewPrivs = true
	putFilter(p, filterInsn{Op: 6, K: scNotify})
	checkCall(t, p, 0, 277, 1, 8|32, 0x1000)
	p.filterCall(172, 0x1004, [6]uint64{})
	if p.signalMask() != p.Mask {
		t.Fatal("suppressed signals before receipt")
	}
	id := p.fds[0].listener
	if p.listenerIOCTL(id, 0xc0502100, 0x1900) != 0 || p.signalMask()&(1<<9) == 0 {
		t.Fatal("killable receive")
	}
	p.words(0x1908, 1<<63, 0)
	if p.listenerIOCTL(id, 0xc0182101, 0x1900) != 0 || p.signalMask()&(1<<9) == 0 {
		t.Fatal("reply can still be interrupted")
	}
	if ret, blocked := p.filterCall(172, 0x1004, [6]uint64{}); !blocked || ret != resume || p.X[0] != 1<<63 {
		t.Fatal("lost signed reply")
	}
	if p.signalMask() != p.Mask {
		t.Fatal("did not restore signal mask")
	}
}

func TestSeccompListenerInFlight(t *testing.T) {
	p := notificationTask(t)
	p.NoNewPrivs = true
	putFilter(p, filterInsn{Op: 6, K: scNotify})
	checkCall(t, p, 0, 277, 1, 8, 0x1000)
	id := p.fds[0].listener
	socketOp(t, p, 199, afUnix, sockDgram, 0, 0x1100)
	pair := p.Uint64(0x1100)
	p.words(0x1200, 0, 0, 0x1300, 1, 0x1400, 24, 0)
	p.words(0x1300, 0x1500, 1)
	p.words(0x1400, 20, 1<<32|1, 0)
	checkCall(t, p, 1, 211, pair&0xffffffff, 0x1200, 0)
	p.closefd(0)
	p.filterCall(172, 0x2000, [6]uint64{})
	if p.listeners[id] == nil || p.SeccompWait == nil || !p.waiting {
		t.Fatal("listener lost before delivery")
	}
	p.closefd(int(pair >> 32))
	if p.listeners[id] != nil {
		t.Fatal("orphaned listener")
	}
	for range 2 {
		p.waiting = false
		if got, blocked := p.filterCall(172, 0x2000, [6]uint64{}); got != -38 || !blocked || p.waiting {
			t.Fatal(got, blocked, p.waiting)
		}
	}
}

func TestSeccompTSYNCWhileWaiting(t *testing.T) {
	p := notificationTask(t)
	p.NoNewPrivs = true
	putFilter(p, filterInsn{Op: 6, K: scNotify})
	checkCall(t, p, 0, 277, 1, 8, 0x1000)
	q := *p
	q.ID = 2
	p.tasks[q.ID] = &q
	q.filterCall(172, 0x2000, [6]uint64{})
	if !q.waiting || q.SeccompWait == nil {
		t.Fatal("missing notification")
	}
	pending := q.SeccompWait
	putFilter(p, filterInsn{Op: 6, K: scErrno | 7})
	checkCall(t, p, 0, 277, 1, 1, 0x1000)
	q.waiting = false
	q.filterCall(172, 0x2000, [6]uint64{})
	if !q.waiting || q.SeccompWait != pending {
		t.Fatal("replaced notification")
	}
	q.replySeccomp(123, false)
	for _, want := range []int64{123, -7} {
		q.waiting = false
		if got, blocked := q.filterCall(172, 0x2000, [6]uint64{}); got != want || !blocked || q.waiting {
			t.Fatal(got, want)
		}
	}
}
