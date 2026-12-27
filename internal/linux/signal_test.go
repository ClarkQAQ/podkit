package linux

import (
	"testing"
	"time"
)

func TestSignalRestartAndSleep(t *testing.T) {
	p := notificationTask(t)
	p.Actions[14] = [4]uint64{0x2000, 0x10000000}
	for _, num := range []uint64{22, 72, 73, 101, 115, 133, 137, 441, 63} {
		p.X = [32]uint64{}
		p.PC, p.X[8], p.X[31] = 0x3000, num, 0x5000
		p.X[1] = 0x1100
		if num == 115 {
			p.X[1], p.X[3] = 0, 0x1100
		}
		p.words(0x1100, 0, 0)
		p.Until = time.Now().Add(time.Minute)
		p.waiting = true
		p.signal(14)
		p.deliver()
		if p.PC != 0x2000 || p.waiting {
			t.Fatalf("syscall %d did not enter handler", num)
		}
		p.sigreturn()
		if num == 63 {
			if p.PC != 0x3000 || p.X[0] != 0 {
				t.Fatal("blocking read must restart")
			}
		} else if p.PC != 0x3004 || int64(p.X[0]) != -4 || !p.Until.IsZero() {
			t.Fatalf("syscall %d not interrupted: %#x, %d", num, p.PC, p.X[0])
		}
		if num == 101 || num == 115 {
			if rem := p.duration(0x1100); rem <= 0 || rem > time.Minute {
				t.Fatalf("remaining sleep %v", rem)
			}
		}
	}
}

func TestARM64FaultInfo(t *testing.T) {
	p := notificationTask(t)
	const addr = 0x1234567000
	if !p.Reserve(addr, 4096) {
		t.Fatal("reserve")
	}
	p.Actions[11] = [4]uint64{0x2000, 4}
	for _, tc := range []struct {
		addr uint64
		code uint32
	}{{addr + 17, 2}, {addr + 4096, 1}} {
		p.PC, p.X[31], p.Fault = 0x3000, 0x5000, tc.addr
		if !p.catchFault(11, p.PC, signalInfo{Code: 1}) {
			t.Fatal("uncaught fault")
		}
		p.deliver()
		frame := p.X[1]
		if uint32(p.Uint64(frame+8)) != tc.code || p.Uint64(frame+16) != tc.addr || p.Uint64(frame+machineOff) != tc.addr {
			t.Fatalf("incorrect SIGSEGV frame for fault at %#x", tc.addr)
		}
		p.sigreturn()
	}
}

func TestQueuedSignalWait(t *testing.T) {
	p := notificationTask(t)
	p.Put64(0x1000, 1<<33)
	checkCall(t, p, 0, 135, 0, 0x1000, 0, 8)
	checkCall(t, p, -11, 137, 0x1000, 0, 0x1100, 8)
	if p.syscall(137, [6]uint64{0x1000, 0, 0, 8}) != 0 || !p.waiting {
		t.Fatal("signal wait should block")
	}
	p.words(0x1100, 34, 0xffffffff, 501<<32|1, 0xabcdef1234)
	checkCall(t, p, 0, 138, 1, 34, 0x1100)
	p.Put64(0x1118, 123)
	checkCall(t, p, 0, 240, 1, 1, 34, 0x1100)
	checkCall(t, p, -3, 240, 2, 1, 34, 0x1100)
	for _, value := range []uint64{0xabcdef1234, 123} {
		checkCall(t, p, 34, 137, 0x1000, 0x1200, 0, 8)
		if p.Uint64(0x1200) != 34 || p.Uint64(0x1208) != 0xffffffff || p.Uint64(0x1210) != 501<<32|1 || p.Uint64(0x1218) != value {
			t.Fatal("bad queued siginfo")
		}
	}
	if p.Pending != 0 {
		t.Fatal("unconsumed signal")
	}
}

func TestProcessClocksAndTimers(t *testing.T) {
	p := notificationTask(t)
	p.CPUTime = 2 * time.Second
	p.ExitedCPU = time.Second
	checkCall(t, p, 0, 113, 2, 0x1000)
	checkCall(t, p, 0, 113, 3, 0x1100)
	if p.duration(0x1000) != 3*time.Second || p.duration(0x1100) != 2*time.Second {
		t.Fatal("CPU clocks")
	}
	p.words(0x1000, 0, 0, 1, 0)
	checkCall(t, p, 0, 103, 1, 0x1000)
	checkCall(t, p, 0, 103, 2, 0x1000)
	p.started = p.started.Add(-time.Hour)
	p.checkTimers()
	if p.Pending != 0 {
		t.Fatal("CPU timers used elapsed wall time")
	}
	p.CPUTime += time.Second
	p.checkTimers()
	if p.Pending != 1<<25|1<<26 {
		t.Fatal("missing SIGVTALRM/SIGPROF")
	}
}

func TestPOSIXTimer(t *testing.T) {
	p := notificationTask(t)
	p.Mask = 1 << 33
	p.Put64(0x1400, p.Mask)
	p.words(0x1000, 0x123456789, 4<<32|34, 1)
	checkCall(t, p, 0, 107, 3, 0x1000, 0x1100)
	id := p.Uint64(0x1100)
	p.words(0x1200, 1, 0, 2, 0)
	checkCall(t, p, 0, 110, id, 0, 0x1200)
	p.CPUTime = 4 * time.Second
	p.checkTimers()
	p.CPUTime += 1500 * time.Millisecond
	p.checkTimers()
	checkCall(t, p, 0, 108, id, 0x1300)
	if p.duration(0x1310) != 500*time.Millisecond {
		t.Fatal("periodic timer drifted")
	}
	checkCall(t, p, 34, 137, 0x1400, 0x1500, 0, 8)
	if p.Uint64(0x1508) != 0xfffffffe || p.Uint64(0x1510) != 3<<32|id || p.Uint64(0x1518) != 0x123456789 || p.Pending != 0 {
		t.Fatal("timer signal overrun or payload")
	}
	checkCall(t, p, 3, 109, id)
	checkCall(t, p, 0, 111, id)
	checkCall(t, p, -22, 108, id, 0x1300)
}

func TestWaitChildEvents(t *testing.T) {
	p := notificationTask(t)
	child := &task{Kernel: p.Kernel, taskState: taskState{ID: 2, Group: 2, Parent: 1, PGID: 1, SID: 1, CPUTime: 2 * time.Second}}
	p.tasks[2] = child
	fd := uint64(p.addfd(&file{pidfd: 2, flags: nonblock}, 0, false))
	checkCall(t, p, -11, 95, 3, fd, 0x1000, wExited)
	checkCall(t, p, 0, 154, 2, 2)
	checkCall(t, p, 2, 155, 2)
	checkCall(t, p, 0, 129, uint64(0xfffffffe), 19)
	checkCall(t, p, 0, 95, 2, 2, 0x1000, wStopped|wNoWait)
	if p.Uint64(0x1008) != 5 || p.Uint64(0x1010) != 2 || p.Uint64(0x1018) != 19 {
		t.Fatal("stopped siginfo")
	}
	checkCall(t, p, 2, 260, 2, 0x1000, wStopped)
	if p.Uint64(0x1000) != 0x137f {
		t.Fatal("wait4 stop status")
	}
	checkCall(t, p, 0, 260, 2, 0x1000, wStopped|wNoHang)
	checkCall(t, p, 0, 129, 2, 18)
	checkCall(t, p, 2, 260, 2, 0x1000, wContinued)
	if p.Uint64(0x1000) != 0xffff {
		t.Fatal("wait4 continue status")
	}
	child.exit(7, 0, nil)
	checkCall(t, p, 0, 95, 3, fd, 0x1000, wExited|wNoWait, 0x1200)
	if p.Uint64(0x1018) != 7 || p.Uint64(0x1200) != 2 {
		t.Fatal("pidfd wait usage")
	}
	checkCall(t, p, 2, 260, 2, 0x1000, 0, 0x1300)
	checkCall(t, p, 0, 165, 0xffffffff, 0x1400)
	if p.Uint64(0x1300) != 2 || p.Uint64(0x1400) != 2 {
		t.Fatal("child CPU accounting")
	}
	if p.syscall(153, [6]uint64{0x1500}) < 0 || p.Uint64(0x1510) != 200 {
		t.Fatal("times CPU accounting")
	}
	checkCall(t, p, -10, 260, 2)
}
