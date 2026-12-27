package linux

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestSchedulerIdleCancellation(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			opts := Options{Platform: "linux/" + arch}
			fs, err := vfs.Load(testguest.RootFSFor(t, opts.Platform))
			if err != nil {
				t.Fatal(err)
			}
			k, err := New(t.Context(), fs, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p, err := k.Spawn(ctx, Command{Path: "/bin/cat"})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for {
				k.mu.Lock()
				task := k.tasks[int(p.PID)]
				idle := task != nil && task.waiting && task.streamChange != nil && task.retry.IsZero() && task.stopWake != nil
				k.mu.Unlock()
				if idle {
					break
				}
				if time.Since(start) > 5*time.Second {
					t.Fatal("read did not enter an untimed wait")
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			select {
			case <-p.done:
				if _, err := p.Wait(); !errors.Is(err, context.Canceled) {
					t.Fatalf("wait: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancellation did not wake the scheduler")
			}
		})
	}
}

func TestSchedulerWaitDeadlines(t *testing.T) {
	p := notificationTask(t)
	p.words(0x1000, 60, 0)
	checkBlocked(t, p, 101, 0x1000)
	p.finishTurn(false, time.Now())
	if p.retry.IsZero() || p.retry != p.Until || p.canRun() {
		t.Fatal("nanosleep scheduled a poll before its deadline")
	}
	p.retry = time.Now().Add(-time.Second)
	if !p.canRun() {
		t.Fatal("nanosleep deadline did not wake the task")
	}
	p.Until = time.Time{}
	p.block()
	p.finishTurn(false, time.Now())
	if p.retry.IsZero() {
		t.Fatal("wait without a notification lost its fallback timer")
	}
}

func TestBindStdinBeforeSubscription(t *testing.T) {
	p := notificationTask(t)
	p.wake = make(chan struct{}, 1)
	s := newStream()
	src, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	BindStdin(&Process{Stdin: s}, src)
	p.waitStream(s, 0)
	p.finishTurn(false, time.Now())
	if !p.canRun() {
		t.Fatal("stdin binding between read and subscription was lost")
	}
}

func TestEpollEventWake(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 19, 0, nonblock)
	checkCall(t, p, 1, 20)
	p.words(0x1100, 1<<30|1, 42)
	checkCall(t, p, 0, 21, 1, 1, 0, 0x1100)
	ep := p.fds[1]
	checkBlocked(t, p, 22, 1, 0x1200, 1, ^uint64(0))
	p.finishTurn(false, time.Now())
	if len(ep.candidates) != 0 || !p.retry.IsZero() || p.canRun() {
		t.Fatal("epoll polled an idle eventfd")
	}
	p.fds[0].signalEvent(1)
	if !p.canRun() {
		t.Fatal("eventfd did not wake epoll")
	}
	checkCall(t, p, 1, 22, 1, 0x1200, 1, 0)
	p.fds[0].signalEvent(1)
	if len(ep.candidates) != 0 {
		t.Fatal("EPOLLONESHOT watch rearmed without EPOLL_CTL_MOD")
	}
	checkCall(t, p, 0, 21, 1, 3, 0, 0x1100)
	checkCall(t, p, 1, 22, 1, 0x1200, 1, 0)
	checkCall(t, p, 0, 21, 1, 3, 0, 0x1100)
	checkCall(t, p, 0, 57, 0)
	if len(ep.candidates) != 0 {
		t.Fatal("closed eventfd still ready")
	}
}

func TestSchedulerSocketWake(t *testing.T) {
	for _, op := range []string{"read", "epoll", "epollTimer"} {
		t.Run(op, func(t *testing.T) {
			p := notificationTask(t)
			p.wake, p.Kernel.ready = make(chan struct{}, 1), make(chan struct{}, 1)
			defer p.unsubscribeSockets()
			checkCall(t, p, 0, 198, afInet, sockDgram)
			checkCall(t, p, 1, 198, afInet, sockDgram)
			p.words(0x1000, 0x0100007f12340002, 0)
			checkCall(t, p, 0, 200, 0, 0x1000, 16)
			checkCall(t, p, 0, 203, 1, 0x1000, 16)
			var deadline time.Time
			if op != "read" {
				checkCall(t, p, 2, 20)
				p.words(0x1100, 1, 42)
				checkCall(t, p, 0, 21, 2, 1, 0, 0x1100)
				if op == "epollTimer" {
					checkCall(t, p, 3, 85, 1, 0)
					p.words(0x1400, 0, 0, 60, 0)
					checkCall(t, p, 0, 86, 3, 0, 0x1400)
					checkCall(t, p, 0, 21, 2, 1, 3, 0x1100)
					deadline = p.started.Add(p.fds[3].timer.Deadline)
				}
				checkBlocked(t, p, 22, 2, 0x1200, 1, ^uint64(0))
			} else {
				checkBlocked(t, p, 63, 0, 0x1300, 8)
			}
			p.finishTurn(false, time.Now())
			if len(p.socketWaits) != 1 || p.retry != deadline || p.canRun() {
				t.Fatal("UDP wait did not subscribe")
			}
			peer := ipcPeer(p)
			peer.fds = p.fds
			checkCall(t, peer, 8, 64, 1, 0x1000, 8)
			select {
			case <-p.Kernel.ready:
				if !p.canRun() {
					t.Fatal("UDP notification did not wake the task")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("UDP notification did not wake the scheduler")
			}
			p.prepareTick()
			if len(p.socketWaits) != 0 {
				t.Fatal("socket subscription survived retry")
			}
			if op != "read" {
				checkCall(t, p, 1, 22, 2, 0x1200, 1, 0)
			}
			checkCall(t, p, 8, 63, 0, 0x1300, 8)
		})
	}
}

func BenchmarkIdleEventfd(b *testing.B) {
	for _, n := range []int{1, 1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			p := &task{Kernel: &Kernel{}}
			ep := &file{watches: make(map[watchKey]*watch)}
			for fd := range n {
				ep.setWatch(fd, &file{event: &event{}}, &watch{Events: 1})
			}
			b.ReportAllocs()
			for b.Loop() {
				p.epoll(22, ep, 0, 1, 0, 0)
			}
		})
	}
}

func TestSchedulerTimerChange(t *testing.T) {
	p := notificationTask(t)
	p.wake = make(chan struct{}, 1)
	checkCall(t, p, 0, 102, 0, 0x1000)
	checkCall(t, p, 0, 19, 0, 0)
	checkBlocked(t, p, 63, 0, 0x1100, 8)
	p.finishTurn(false, time.Now())
	if p.canRun() || !p.retry.IsZero() {
		t.Fatal("getitimer enabled periodic polling")
	}
	peer := ipcPeer(p)
	peer.Group, peer.Timers = p.Group, p.Timers
	peer.words(0x1200, 0, 0, 60, 0)
	checkCall(t, peer, 0, 103, 0, 0x1200)
	if !p.canRun() {
		t.Fatal("sibling armed timer without waking waiter")
	}
	p.finishTurn(true, time.Now())
	if want := p.started.Add(p.Timers.Interval[0].Deadline); p.retry != want {
		t.Fatalf("next wake = %v, want %v", p.retry, want)
	}
	p.scheduleRing(&file{ring: &ioRing{}})
	p.canRun()
	if p.retry.IsZero() || time.Until(p.retry) > time.Millisecond {
		t.Fatal("deferred I/O did not shorten the wait")
	}
	clear(p.ringWork)
}

func TestSchedulerChildWait(t *testing.T) {
	p := notificationTask(t)
	p.wake = make(chan struct{}, 1)
	child := ipcPeer(p)
	checkBlocked(t, p, 260, ^uint64(0))
	p.finishTurn(false, time.Now())
	if !p.retry.IsZero() || p.canRun() {
		t.Fatal("wait4 polled a direct child")
	}
	child.exit(0, 0, nil)
	if !p.canRun() {
		t.Fatal("child exit did not wake wait4")
	}
	checkCall(t, p, int64(child.ID), 260, ^uint64(0))
	sibling := ipcPeer(p)
	sibling.Group = p.Group
	ipcPeer(sibling)
	checkBlocked(t, p, 260, ^uint64(0))
	p.finishTurn(false, time.Now())
	if p.retry.IsZero() {
		t.Fatal("a sibling's child does not notify this thread directly")
	}
}

func TestSchedulerFailedTimedWait(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 19, 0, nonblock)
	checkCall(t, p, 1, 20)
	p.words(0x1100, 1, 42)
	checkCall(t, p, 0, 21, 1, 1, 0, 0x1100)
	checkBlocked(t, p, 22, 1, 0, 1, 60000)
	p.fds[0].signalEvent(1)
	checkCall(t, p, -14, 22, 1, 0, 1, 60000)
	p.finishTurn(true, time.Now())
	if !p.Until.IsZero() {
		t.Fatal("failed epoll_wait left a deadline on the next syscall")
	}
}

func TestSchedulerSocketTimeoutCleared(t *testing.T) {
	p := notificationTask(t)
	p.wake = make(chan struct{}, 1)
	defer p.unsubscribeSockets()
	checkCall(t, p, 0, 198, afInet, sockDgram)
	p.words(0x1000, 60, 0)
	checkCall(t, p, 0, 208, 0, 1, 20, 0x1000, 16)
	checkBlocked(t, p, 63, 0, 0x1100, 8)

	peer := ipcPeer(p)
	peer.fds = p.fds
	peer.words(0x1000, 0, 0)
	checkCall(t, peer, 0, 208, 0, 1, 20, 0x1000, 16)
	p.X[8] = 63
	if _, interrupt := p.interruptSocket(); !interrupt {
		t.Fatal("clearing SO_RCVTIMEO made the pending read restartable")
	}
	p.Until = time.Now().Add(-time.Second)
	p.prepareTick()
	checkCall(t, p, -11, 63, 0, 0x1100, 8)
	checkBlocked(t, p, 63, 0, 0x1100, 8)
	p.finishTurn(false, time.Now())
	if !p.retry.IsZero() || p.canRun() {
		t.Fatal("new socket read inherited an expired deadline")
	}
}

func TestSchedulerTerminalModeChange(t *testing.T) {
	p := notificationTask(t)
	p.Terminal = newTerminal(p.ID, Command{})
	p.addfd(&file{tty: true, input: newStream()}, 0, false)
	const vtime, vmin = 17 + 5, 17 + 6
	p.Terminal.Attr[12] &^= 2
	p.Terminal.Attr[vtime], p.Terminal.Attr[vmin] = 10, 0
	checkBlocked(t, p, 63, 0, 0x1100, 8)
	p.Terminal.Attr[vmin] = 1
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, 0, 63, 0, 0x1100, 8)
	checkBlocked(t, p, 63, 0, 0x1100, 8)
	p.finishTurn(false, time.Now())
	if !p.retry.IsZero() || p.canRun() {
		t.Fatal("new terminal read inherited an expired deadline")
	}
}

func TestSchedulerFutexSignalDeadline(t *testing.T) {
	for _, timeout := range []uint64{0, 0x1100} {
		p := notificationTask(t)
		p.Actions[10] = [4]uint64{0x2000, 0x10000000} // SA_RESTART
		p.PC, p.X[8], p.X[31] = 0x3000, 98, 0x5000
		p.X[0], p.X[3] = 0x1000, timeout
		p.words(0x1100, 60, 0)
		checkBlocked(t, p, 98, 0x1000, 0, 0, timeout)
		p.signal(10)
		p.deliver()
		if p.PC != 0x2000 || !p.Until.IsZero() || len(p.Futexes) != 0 {
			t.Fatal("signal handler inherited the futex wait")
		}
		p.sigreturn()
		if timeout == 0 {
			if p.PC != 0x3000 || p.X[0] != 0x1000 {
				t.Fatal("untimed FUTEX_WAIT did not restart")
			}
		} else if p.PC != 0x3004 || int64(p.X[0]) != -4 {
			t.Fatal("timed FUTEX_WAIT did not return EINTR")
		}
	}
}

func TestSchedulerStoppedFutexDeadline(t *testing.T) {
	p := notificationTask(t)
	p.X[8] = 98
	p.words(0x1100, 60, 0)
	checkBlocked(t, p, 98, 0x1000, 0, 0, 0x1100)
	deadline := p.Until
	p.signal(19)
	p.signal(18)
	checkBlocked(t, p, 128, 0x1000, 0, 0, 0x1100)
	if p.Until != deadline {
		t.Fatal("SIGCONT extended the futex deadline")
	}
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, -110, 128, 0x1000, 0, 0, 0x1100)
}

func TestSchedulerHangup(t *testing.T) {
	p := notificationTask(t)
	p.Terminal = newTerminal(p.ID, Command{})
	p.setAction(1, [4]uint64{1})
	p.addfd(&file{tty: true, input: newStream()}, 0, false)
	checkBlocked(t, p, 63, 0, 0x1000, 8)
	p.finishTurn(false, time.Now())
	peer := ipcPeer(p)
	peer.Terminal = p.Terminal
	peer.EffectiveCaps = 1 << capSysTTYConfig
	checkCall(t, peer, 0, 58)
	if !p.canRun() {
		t.Fatal("vhangup did not wake a reader ignoring SIGHUP")
	}
	checkCall(t, p, 0, 63, 0, 0x1000, 8)
}

func TestEpollTCPHalfClose(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 198, afInet, sockStream)
	checkCall(t, p, 1, 198, afInet, sockStream)
	p.words(0x1000, 0x0100007f12340002, 0)
	checkCall(t, p, 0, 200, 0, 0x1000, 16)
	checkCall(t, p, 0, 201, 0, 1)
	socketOp(t, p, 203, 1, 0x1000, 16)
	socketOp(t, p, 202, 0)
	p.wake, p.Kernel.ready = make(chan struct{}, 1), make(chan struct{}, 1)
	defer p.unsubscribeSockets()
	checkCall(t, p, 3, 20)
	p.words(0x1100, 0x2000, 42)
	checkCall(t, p, 0, 21, 3, 1, 2, 0x1100)
	checkBlocked(t, p, 22, 3, 0x1200, 1, ^uint64(0))
	p.finishTurn(false, time.Now())
	peer := ipcPeer(p)
	peer.fds = p.fds
	checkCall(t, peer, 0, 210, 1, 1)
	select {
	case <-p.Kernel.ready:
		if !p.canRun() {
			t.Fatal("FIN did not wake epoll")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing EPOLLRDHUP wakeup")
	}
	p.prepareTick()
	checkCall(t, p, 1, 22, 3, 0x1200, 1, 0)
	if p.Uint64(0x1200) != 0x2000 || p.ready(2, 4)&0x2000 != 0 {
		t.Fatal("TCP half-close was not filtered by the requested events")
	}
}
