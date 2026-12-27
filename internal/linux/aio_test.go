package linux

import (
	"testing"
	"time"
)

func TestLinuxAIO(t *testing.T) {
	p := notificationTask(t)
	p.CPUs = 1
	checkCall(t, p, -14, 0, 0, 0)
	checkCall(t, p, -11, 0, 65537, 0x1000)
	checkCall(t, p, -22, 0, 1<<23, 0x1000)
	checkCall(t, p, -22, 0, 0, 0x1000)
	checkCall(t, p, 0, 0, 64, 0x1000)
	checkCall(t, p, -11, 0, 65536, 0x1008)
	base := p.Uint64(0x1000)
	if p.Uint64(base)>>32 != 255 || uint32(p.Uint64(base+16)) != 0xa10a10a1 {
		t.Fatal("missing AIO ring header")
	}
	if p.open("/tmp/aio", 0x42, 0600) != 0 {
		t.Fatal("open")
	}
	checkCall(t, p, 1, 19, 0, nonblock)
	p.Put64(0x1800, 0xdeadbeef)
	p.words(0x1100, 0x1200, 0x1240)
	p.words(0x1200, 12, 0, 1, 0x1800, 8, 7, 0, 1<<32|1)
	p.words(0x1240, 13, 0, 7, 0x1700, 1, 7, 0, 1<<32|1)
	p.words(0x1700, 0x1900, 8)
	checkCall(t, p, 2, 2, base, 2, 0x1100)
	checkCall(t, p, 8, 63, 1, 0x1500, 8)
	if p.Uint64(0x1500) != 2 || p.Uint64(0x1900) != 0xdeadbeef {
		t.Fatal("lost completion or data")
	}
	checkCall(t, p, 2, 292, base, 2, 4, 0x1400)
	for i := range uint64(2) {
		event := 0x1400 + 32*i
		if p.Uint64(event) != 12+i || p.Uint64(event+8) != 0x1200+i*64 || p.Uint64(event+16) != 8 {
			t.Fatal("invalid io_event")
		}
	}
	checkCall(t, p, 0, 4, base, 1, 1, 0x1400, 0x1600)
	p.words(0x1200, 14, 0, 1<<32|5, 1, 0, 0, 0, 0)
	checkCall(t, p, 1, 2, base, 1, 0x1100)
	checkBlocked(t, p, 4, base, 1, 1, 0x1400)
	checkCall(t, p, -14, 3, base, 0, 0)
	p.Put32(0x1208, 1)
	checkCall(t, p, -22, 3, base, 0x1200, 0)
	p.Put32(0x1208, 0)
	checkCall(t, p, -115, 3, base, 0x1200, 0x1400)
	checkCall(t, p, 1, 4, base, 1, 1, 0x1400)
	if p.Uint64(0x1400) != 14 || p.Uint64(0x1410) != 0 {
		t.Fatal("lost cancellation")
	}
	checkCall(t, p, 0, 1, base)
	checkCall(t, p, -22, 1, base)
}

func testRing(t *testing.T, p *task) uint64 {
	t.Helper()
	checkCall(t, p, 0, 425, 4, 0x1000)
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 1, 0, 0)
	checkCall(t, p, 0x7000, 222, 0x7000, 4096, 3, 1, 0, 0x10000000)
	if p.Uint64(0x1000) != 8<<32|4 || p.Uint64(0x6008) != 4<<32|3 {
		t.Fatal("wrong SQ/CQ size")
	}
	for i := range uint32(4) {
		p.Put32(0x6040+4*uint64(i), i)
	}
	return 0x6000 + uint64(uint32(p.Uint64(0x1000+100)))
}

func TestUringIO(t *testing.T) {
	p := notificationTask(t)
	cq := testRing(t, p)
	if p.open("/tmp/ring", 0x42, 0600) != 1 {
		t.Fatal("open")
	}
	checkCall(t, p, 2, 19, 0, nonblock)
	p.Put32(0x1100, 1)
	p.Put32(0x1104, 2)
	checkCall(t, p, 0, 427, 0, 2, 0x1100, 1)
	checkCall(t, p, 0, 427, 0, 4, 0x1104, 1)
	p.words(0x1120, 0x1400, 8)
	checkCall(t, p, 0, 427, 0, 0, 0x1120, 1)
	checkCall(t, p, 0, 427, 0, 8, 0x2000, 64)
	if p.Uint64(0x2010+22*8) != 1<<16|22 || p.Uint64(0x2010+57*8) != 57 {
		t.Fatal("incorrect opcode probe")
	}
	checkCall(t, p, 0, 57, 1)
	p.Put64(0x1300, 0x12345678)
	p.words(0x7000, 1<<8|23, 4, 0x1300, 8, 42)
	p.words(0x7040, 1<<8|4, 4, 0x1400, 8, 43)
	p.words(0x7080, 255, 0, 0, 0, 44)
	p.Put32(0x6004, 3)
	checkCall(t, p, 3, 426, 0, 3, 3, 1)
	if p.Uint64(0x1400) != 0x12345678 || uint32(p.Uint64(0x6000)) != 3 || p.Uint64(0x6018) != 3<<32 {
		t.Fatal("shared ring state or data lost")
	}
	if p.Uint64(cq) != 42 || p.Uint64(cq+8) != 8 || p.Uint64(cq+16) != 43 || p.Uint64(cq+24) != 8 || int32(p.Uint64(cq+40)) != -95 {
		t.Fatal("invalid CQE")
	}
	checkCall(t, p, 8, 63, 2, 0x1500, 8)
	if p.Uint64(0x1500) != 3 || p.ready(0, 1) != 1 {
		t.Fatal("missing eventfd or poll notification")
	}
	p.Put32(0x6018, 3)
	if p.ready(0, 1) != 0 {
		t.Fatal("CQ still ready after drain")
	}
	p.words(0x1600, 0, 0, 0x1700)
	checkCall(t, p, -62, 426, 0, 0, 1, 9, 0x1600, 24)
}

func TestUringWaitKeepsDeadline(t *testing.T) {
	p := notificationTask(t)
	testRing(t, p)
	p.words(0x1600, 0, 0, 0x1700)
	p.words(0x1700, 60, 0)
	checkBlocked(t, p, 426, 0, 0, 1, 9, 0x1600, 24)
	deadline := p.Until
	p.Put64(0x1610, ^uint64(0))
	checkBlocked(t, p, 426, 0, 0, 1, 9, 0x1600, 24)
	if deadline.IsZero() || p.Until != deadline {
		t.Fatal("io_uring_enter replaced its original deadline")
	}
	p.Put64(0x1610, 0)
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, -62, 426, 0, 0, 1, 9, 0x1600, 24)
}

func TestAsyncSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.CPUs = 1
	cq := testRing(t, p)
	checkCall(t, p, 1, 19, 0, nonblock)
	checkCall(t, p, 0, 0, 2, 0x1200)
	base := p.Uint64(0x1200)
	p.words(0x1300, 0x1400)
	p.words(0x1400, 13, 0, 1<<32|5, 1, 0, 0, 0, 0)
	checkCall(t, p, 1, 2, base, 1, 0x1300)
	p.words(0x7000, 1<<32|6, 0, 0, 1<<32, 123)
	p.words(0x7040, 11, 0, 0x1500, 1, 124)
	p.words(0x1500, 10, 0)
	p.Put32(0x6004, 2)
	checkBlocked(t, p, 426, 0, 2, 1, 1)
	k := restoreIPC(t, p)
	q := k.tasks[1]
	q.Put64(0x1600, 1)
	checkCall(t, q, 8, 64, 1, 0x1600, 8)
	q.advanceIO()
	checkCall(t, q, 2, 426, 0, 2, 1, 1)
	if q.Uint64(cq) != 123 || q.Uint64(cq+8) != 1 || q.Uint64(0x6018) != 1<<32 {
		t.Fatal("lost or duplicated poll after resume")
	}
	checkCall(t, q, 1, 4, base, 1, 1, 0x1700)
	if q.Uint64(0x1710) != 1 {
		t.Fatal("lost AIO poll")
	}
	q.started = q.started.Add(-11 * time.Second)
	q.advanceIO()
	if q.Uint64(cq+16) != 124 || int32(q.Uint64(cq+24)) != -62 {
		t.Fatal("timer did not fire after restore")
	}
}

func TestRingQuery(t *testing.T) {
	p := notificationTask(t)
	const fd = ^uint64(0)
	checkCall(t, p, -22, 427, fd, ringRegisterQuery, 0, 1)
	checkCall(t, p, 0, 427, fd, ringRegisterQuery, 0, 0)
	checkCall(t, p, -14, 427, fd, ringRegisterQuery, 0x8000, 0)
	p.words(0x1000, 0x1100, 0x1200, 64<<32, 0, 0)
	p.words(0x1100, 0, 0x1300, 8<<32|99, 0, 0)
	p.Put64(0x1230, 1)
	p.Put64(0x1300, 1)
	checkCall(t, p, 0, 427, fd, ringRegisterQuery, 0x1000, 0)
	if p.Uint64(0x1010)>>32 != 48 || p.Uint64(0x1200) != 38<<32|65 || p.Uint64(0x1230) != 0 {
		t.Fatal("query did not truncate and zero-extend opcode information")
	}
	if int32(p.Uint64(0x1118)) != -95 || p.Uint64(0x1110)>>32 != 0 || p.Uint64(0x1300) != 0 {
		t.Fatal("invalid query result was not reported in the second header")
	}
	p.words(0x1000, 0, 0x1200, 8<<32, 0, 0)
	checkCall(t, p, 0, 427, fd, ringRegisterQuery, 0x1000, 0)
	if p.Uint64(0x1010)>>32 != 8 {
		t.Fatal("small query buffer returned a full size")
	}
}
