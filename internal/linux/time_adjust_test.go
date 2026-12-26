package linux

import (
	"testing"
	"time"
)

func TestAdjustGuestTime(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -14, 171, 0)
	checkCall(t, p, -95, 266, 1, 0x1000)
	checkCall(t, p, -22, 266, 100, 0x1000)
	checkCall(t, p, 0, 171, 0x1000)
	if p.Uint64(0x1058) != 10000 {
		t.Fatal("tick length")
	}
	p.Put32(0x1000, 0x2182) // ADJ_NANO | ADJ_SETOFFSET | ADJ_TAI | ADJ_FREQUENCY
	checkCall(t, p, -1, 171, 0x1000)
	p.EffectiveCaps |= 1 << capSysTime
	p.Put64(0x1010, 100<<16)
	p.Put64(0x1030, 37)
	p.words(0x1048, 1<<62, 0)
	checkCall(t, p, -22, 171, 0x1000)
	p.words(0x1048, 10, 1e9)
	checkCall(t, p, -22, 171, 0x1000)
	p.Put64(0x1050, 123456789)
	checkCall(t, p, 0, 266, 0, 0x1000)
	if p.wallOffset != 10123456789 || p.Uint64(0x10a0) != 37 || p.Uint64(0x1028) != 0x2000 {
		t.Fatal("clock adjustment or TAI offset lost")
	}
	p.Put32(0x1000, 0)
	checkCall(t, p, 0, 171, 0x1000)
	checkCall(t, p, 0, 113, 11, 0x1100)
	if p.Uint64(0x1010) != 100<<16 || p.duration(0x1100)-p.duration(0x1048) < 37*time.Second {
		t.Fatal("TAI clock or frequency")
	}
	p.Put32(0x1000, 0x4000)
	p.Put64(0x1058, 123)
	checkCall(t, p, -22, 171, 0x1000)
	p.words(0x1000, 0x8001, 1000000)
	checkCall(t, p, 0, 171, 0x1000)
	p.started = p.started.Add(-1000 * time.Second)
	p.Put32(0x1000, 0xa001)
	checkCall(t, p, 0, 171, 0x1000)
	if us := p.Uint64(0x1008); us > 500000 || us < 499000 {
		t.Fatalf("remaining slew %d us", us)
	}
}

func TestRestartStoppedSleep(t *testing.T) {
	p := notificationTask(t)
	p.words(0x1000, 60, 0)
	p.X[8] = 101
	p.Until = time.Now().Add(-time.Second)
	p.waiting = true
	p.signal(19)
	p.signal(18)
	if p.Stopped || p.X[8] != 128 {
		t.Fatal("missing restart after SIGCONT")
	}
	checkCall(t, p, 0, 128, 0x1000)
	checkCall(t, p, 0, 128)
	p.words(0x1000, 0, 0)
	checkCall(t, p, 0, 101, 0x1000)
	checkCall(t, p, -4, 128)
}

func TestVirtualHangup(t *testing.T) {
	p := notificationTask(t)
	p.Terminal = newTerminal(p.ID, Command{})
	p.Mask = 1
	p.addfd(&file{tty: true, input: newStream()}, 0, false)
	checkCall(t, p, -1, 58)
	p.EffectiveCaps = 1 << capSysTTYConfig
	checkCall(t, p, 0, 58)
	if p.Terminal != nil || p.Pending&1 == 0 || p.ready(0, 1)&16 == 0 {
		t.Fatal("terminal still attached or missing SIGHUP/POLLHUP")
	}
	checkCall(t, p, 0, 63, 0, 0x1000, 1)
	checkCall(t, p, -5, 64, 0, 0x1000, 1)
	checkCall(t, p, -5, 29, 0, 0x5401, 0x1000)
}

func TestGuestAccounting(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -1, 89, 0)
	p.EffectiveCaps |= 1<<capSysPacct | 1<<capSysTime
	p.Write(0x1000, []byte("/acct\x00"))
	checkCall(t, p, -2, 89, 0x1000)
	if err := p.FS.WriteFile("/acct", nil, 0600); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 0, 89, 0x1000)
	checkCall(t, p, -14, 89, 0xa000)
	p.words(0x1100, 0x80, 0, 0, 0, 0, 0, 37)
	checkCall(t, p, 0, 171, 0x1100)
	p = restoreIPC(t, p).tasks[p.ID]
	if p.adjust.TAI != 37 || p.accounting == nil {
		t.Fatal("lost clock or accounting state")
	}
	for id := 2; id <= 3; id++ {
		child := &task{Kernel: p.Kernel, taskState: taskState{ID: id, Group: id, Parent: 1, CPUTime: time.Second}}
		p.tasks[id] = child
		copy(child.Comm[:], "demo")
		child.exit(7, 0, nil)
	}
	checkCall(t, p, 0, 89, 0)
	b, err := p.FS.ReadFile("/acct")
	if err != nil || len(b) != 128 || b[1] != 3 || le.Uint32(b[4:]) != 7<<8 || le.Uint32(b[16:]) != 2 ||
		le.Uint32(b[80:]) != 3 || le.Uint16(b[32:]) != 100 || string(b[48:52]) != "demo" {
		t.Fatalf("invalid acct_v3 record %x %v", b, err)
	}
}

func TestSealedSysVSegment(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 1, 194, 0, 4096, 0600)
	checkCall(t, p, 0x6000, 196, 1, 0x6000, 0)
	checkCall(t, p, 0, 462, 0x6000, 4096, 0)
	checkCall(t, p, -1, 197, 0x6000)
	checkCall(t, p, -1, 196, 1, 0x6000, 040000)
}
