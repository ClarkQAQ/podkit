package linux

import "testing"

func TestScheduler(t *testing.T) {
	p := notificationTask(t)
	p.CPUs = 3
	checkCall(t, p, 8, 123, 0, 8, 0x1100)
	if p.Uint64(0x1100) != 7 {
		t.Fatal("initial CPU set")
	}
	p.Put64(0x1100, 8)
	checkCall(t, p, -22, 122, 1, 8, 0x1100)
	p.Put64(0x1100, 10)
	checkCall(t, p, 0, 122, 1, 8, 0x1100)
	checkCall(t, p, 8, 123, 0, 8, 0x1100)
	if p.Uint64(0x1100) != 2 {
		t.Fatal("updated CPU set")
	}
	checkCall(t, p, -3, 123, 2, 8, 0x1100)
	checkCall(t, p, 0, 119, 1, 3, 0x1200)
	checkCall(t, p, 3, 120, 0)
	checkCall(t, p, 0, 140, 0, 1, 5)
	checkCall(t, p, 15, 141, 0, 0)
}

func TestCapabilityQuery(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 90, 0x1100, 0)
	if p.Uint64(0x1100) != 0x20080522 {
		t.Fatal("capability version negotiation")
	}
	p.Put64(0x1210, 1)
	checkCall(t, p, -1, 91, 0x1100, 0x1200)
	checkCall(t, p, 0, 90, 0x1100, 0x1200)
	checkCall(t, p, 0, 91, 0x1100, 0x1200)
	p.Put32(0x1104, 72)
	checkCall(t, p, -3, 90, 0x1100, 0x1200)
	checkCall(t, p, -14, 90, 0x9000, 0x1200)
}

func TestProcessControl(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 167, 7)
	checkCall(t, p, 0, 167, 8, 1)
	checkCall(t, p, -22, 167, 8, 2)
	checkCall(t, p, 1, 167, 7)
	checkCall(t, p, 0, 167, 8, 0)
	checkCall(t, p, 0, 167, 7)
	p.Write(0x1100, []byte("worker\x00"))
	checkCall(t, p, 0, 167, 15, 0x1100)
	checkCall(t, p, 0, 167, 16, 0x1200)
	if name, ok := p.String(0x1200); !ok || name != "worker" {
		t.Fatalf("thread name %q", name)
	}
	checkCall(t, p, 0, 167, 39)
	checkCall(t, p, 0, 167, 38, 1)
	checkCall(t, p, -22, 167, 38, 0)
	checkCall(t, p, 1, 167, 39)
	checkCall(t, p, -22, 220, 0x10000000|17)
}
