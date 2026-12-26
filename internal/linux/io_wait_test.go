package linux

import (
	"testing"
	"time"
)

func TestEpollRefill(t *testing.T) {
	for _, kind := range []string{"eventfd", "pipe", "unix", "udp"} {
		t.Run(kind, func(t *testing.T) {
			p := notificationTask(t)
			write := uint64(1)
			switch kind {
			case "eventfd":
				checkCall(t, p, 0, 19, 0, nonblock)
				write = 0
			case "pipe":
				checkCall(t, p, 0, 59, 0x1000, nonblock)
			case "unix":
				checkCall(t, p, 0, 199, afUnix, sockDgram|nonblock, 0, 0x1000)
			case "udp":
				checkCall(t, p, 0, 198, afInet, sockDgram|nonblock)
				checkCall(t, p, 1, 198, afInet, sockDgram|nonblock)
				p.words(0x1000, 0x0100007f12340002, 0)
				checkCall(t, p, 0, 200, 0, 0x1000, 16)
				checkCall(t, p, 0, 203, 1, 0x1000, 16)
			}
			ep := write + 1
			checkCall(t, p, int64(ep), 20)
			p.words(0x1100, 1<<31|1, 42)
			checkCall(t, p, 0, 21, ep, 1, 0, 0x1100)
			p.Put64(0x1200, 1)
			for range 2 {
				checkCall(t, p, 8, 64, write, 0x1200, 8)
				checkCall(t, p, 1, 22, ep, 0x1300, 1, 0)
				checkCall(t, p, 0, 22, ep, 0x1300, 1, 0)
				checkCall(t, p, 8, 63, 0, 0x1400, 8)
				checkCall(t, p, -11, 63, 0, 0x1400, 8)
			}
		})
	}
}

func TestEventfdUndrainedEdges(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 19, 0, nonblock)
	checkCall(t, p, 1, 20)
	p.words(0x1100, 1<<31|1, 42)
	checkCall(t, p, 0, 21, 1, 1, 0, 0x1100)
	p.Put64(0x1200, 1)
	for range 2 {
		checkCall(t, p, 8, 64, 0, 0x1200, 8)
		checkCall(t, p, 1, 22, 1, 0x1300, 1, 0)
		checkCall(t, p, 0, 22, 1, 0x1300, 1, 0)
	}
	ref := ioRef{f: p.fds[0]}
	ref.notify()
	ref.notify()
	checkCall(t, p, 1, 22, 1, 0x1300, 1, 0)
	checkCall(t, p, 0, 22, 1, 0x1300, 1, 0)
	p.Put64(0x1200, ^uint64(1))
	checkCall(t, p, -11, 64, 0, 0x1200, 8)
	checkCall(t, p, 0, 22, 1, 0x1300, 1, 0)
	p.words(0x1100, 1<<31|4, 43)
	checkCall(t, p, 0, 21, 1, 3, 0, 0x1100)
	checkCall(t, p, 1, 22, 1, 0x1300, 1, 0)
	checkCall(t, p, 8, 63, 0, 0x1400, 8)
	if got := p.Uint64(0x1400); got != 4 {
		t.Fatalf("eventfd counter = %d, want 4", got)
	}
	checkCall(t, p, 1, 22, 1, 0x1300, 1, 0)
	checkCall(t, p, 0, 22, 1, 0x1300, 1, 0)
}

func TestEpollFileIdentity(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 59, 0x1000, nonblock)
	checkCall(t, p, 2, 20)
	checkCall(t, p, 3, 23, 0)
	p.words(0x1100, 1<<30|1, 42)
	checkCall(t, p, 0, 21, 2, 1, 0, 0x1100)
	checkCall(t, p, 0, 57, 0)
	checkCall(t, p, 0, 19, 0, nonblock)
	checkCall(t, p, -2, 21, 2, 2, 0, 0)
	p.words(0x1100, 1, 84)
	checkCall(t, p, 0, 21, 2, 1, 0, 0x1100)
	checkCall(t, p, 0, 57, 1)
	checkCall(t, p, 1, 22, 2, 0x1200, 2, 0)
	if p.Uint64(0x1208) != 42 || p.Uint64(0x1200)&16 == 0 {
		t.Fatal("lost the registration on the aliased pipe")
	}
	checkCall(t, p, 0, 22, 2, 0x1200, 2, 0)
	checkCall(t, p, 0, 57, 3)
	if len(p.fds[2].watches) != 1 {
		t.Fatal("last close left a stale watch")
	}
	checkCall(t, p, 8, 64, 0, 0x1100, 8)
	checkCall(t, p, 1, 22, 2, 0x1200, 2, 0)
	if p.Uint64(0x1208) != 84 {
		t.Fatal("fd reuse inherited stale data")
	}
	checkCall(t, p, 1, 20)
	checkCall(t, p, 0, 21, 1, 1, 2, 0x1100)
	checkCall(t, p, -40, 21, 2, 1, 1, 0x1100)
	checkCall(t, p, 1, 22, 1, 0x1200, 1, 0)
}

func TestSocketTimeouts(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 199, afUnix, sockDgram, 0, 0x1000)
	p.words(0x1100, 0, 1e6)
	checkCall(t, p, -33, 208, 0, 1, 66, 0x1100, 16)
	p.words(0x1100, 0, 120000)
	checkCall(t, p, 0, 208, 0, 1, 66, 0x1100, 16)
	p.Put32(0x1200, 16)
	checkCall(t, p, 0, 209, 0, 1, 20, 0x1300, 0x1200)
	if p.Uint64(0x1308) != 120000 {
		t.Fatal("new and old timeout options disagree")
	}
	p.syscall(63, [6]uint64{0, 0x1400, 8})
	if !p.waiting || p.Until.IsZero() {
		t.Fatal("no receive deadline")
	}
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, -11, 63, 0, 0x1400, 8)
}

func TestTCPTimeouts(t *testing.T) {
	p := notificationTask(t)
	for i := range 3 {
		checkCall(t, p, int64(i), 198, afInet, sockStream)
	}
	p.words(0x1000, 0x0100007f12340002, 0)
	checkCall(t, p, 0, 200, 0, 0x1000, 16)
	checkCall(t, p, 0, 201, 0, 1)
	p.words(0x1100, 0, 120000)
	checkCall(t, p, 0, 208, 0, 1, 20, 0x1100, 16)
	checkBlocked(t, p, 202, 0)
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, -11, 202, 0)
	socketOp(t, p, 203, 1, 0x1000, 16)
	checkCall(t, p, 0, 208, 2, 1, 67, 0x1100, 16)
	checkBlocked(t, p, 203, 2, 0x1000, 16)
	if p.Until.IsZero() {
		t.Fatal("blocked connect has no deadline")
	}
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, -115, 203, 2, 0x1000, 16)
	checkCall(t, p, 3, 242, 0)
	checkBlocked(t, p, 63, 3, 0x1400, 8)
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, -11, 63, 3, 0x1400, 8)
}

func TestRecvMMsgTimeout(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 199, afUnix, sockDgram, 0, 0x1000)
	p.words(0x1100, 1, 0)
	for i := range uint64(2) {
		p.words(0x1200+64*i, 0, 0, 0x1300+16*i, 1)
		p.words(0x1300+16*i, 0x1400+8*i, 8)
	}
	checkCall(t, p, 8, 64, 1, 0x1100, 8)
	p.syscall(243, [6]uint64{0, 0x1200, 2, 0, 0x1100})
	if !p.waiting || p.mmsg == nil || p.mmsg.count != 1 {
		t.Fatal("partial batch did not wait")
	}
	p.mmsg.until = time.Now().Add(-time.Second)
	checkCall(t, p, 1, 243, 0, 0x1200, 2, 0, 0x1100)
	if p.Uint64(0x1238) != 8 || p.Uint64(0x1400) != 1 || p.duration(0x1100) != 0 {
		t.Fatal("partial batch lost data or retained timeout")
	}
	checkCall(t, p, 0, 243, 0, 0x1200, 2, 0, 0x1100)
	checkCall(t, p, 8, 64, 1, 0x1100, 8)
	checkCall(t, p, 1, 243, 0, 0x1200, 2, 0x10000)
}
