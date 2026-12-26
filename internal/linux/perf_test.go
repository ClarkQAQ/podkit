package linux

import (
	"testing"
	"time"
)

func TestPerfGroup(t *testing.T) {
	p := notificationTask(t)
	const any = 0xffffffff
	p.words(0x1000, 128<<32|1, 1, 0, 0, 15, perfDisabled)
	checkCall(t, p, 0, 241, 0x1000, 0, any, any, 8)
	checkCall(t, p, 1, 25, 0, 1)
	p.words(0x1008, 3, 0, 0, 4, 0)
	checkCall(t, p, 1, 241, 0x1000, 0, any, 0)
	p.accountPerf(p, time.Second)
	checkCall(t, p, 0, 29, 0, 0x2400, 1)
	p.accountPerf(p, 123)
	p.waiting = true
	p.accountPerf(p, 200)
	checkCall(t, p, 0, 29, 0, 0x2401, 1)
	p.accountPerf(p, time.Second)
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, -28, 63, 0, 0x1100, 55)
	checkCall(t, q, 56, 63, 0, 0x1100, 56)
	checkCall(t, q, 0, 29, 1, 0x80082407, 0x1200)
	for i, want := range []uint64{2, 323, 323, 323, 1, 1, q.Uint64(0x1200)} {
		if got := q.Uint64(0x1100 + 8*uint64(i)); got != want {
			t.Fatalf("perf field %d = %d, want %d", i, got, want)
		}
	}
	checkCall(t, q, 0, 29, 0, 0x2403, 1)
	checkCall(t, q, 16, 63, 1, 0x1100, 16)
	if q.Uint64(0x1100) != 0 || q.Uint64(0x1108) != 2 {
		t.Fatal("reset or event ID")
	}
	checkCall(t, q, 0, 57, 0)
	checkCall(t, q, 0, 57, 1)
	if len(q.perf) != 0 {
		t.Fatal("counter survived final close")
	}
}

func TestPerfSoftware(t *testing.T) {
	p := notificationTask(t)
	const any = 0xffffffff
	checkCall(t, p, -14, 241, 0, 0, any, any)
	p.words(0x1000, 8<<32|1)
	checkCall(t, p, -7, 241, 0x1000, 0, any, any)
	p.words(0x1000, 64<<32)
	checkCall(t, p, -95, 241, 0x1000, 0, any, any)
	p.words(0x1000, 64<<32|1, 1, 100)
	checkCall(t, p, -95, 241, 0x1000, 0, any, any)
	p.words(0x1008, 0, 0)
	checkCall(t, p, -3, 241, 0x1000, 42, any, any)
	checkCall(t, p, -22, 241, 0x1000, any, any, any)
	checkCall(t, p, 0, 241, 0x1000, any, 0, any)
	p.started = p.started.Add(-time.Second)
	checkCall(t, p, 8, 63, 0, 0x1100, 8)
	if p.Uint64(0x1100) < uint64(time.Second) {
		t.Fatal("CPU-wide clock omitted idle time")
	}
}
