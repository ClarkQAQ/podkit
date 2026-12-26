package linux

import (
	"strings"
	"testing"
	"time"
)

func TestGuestCPUInfo(t *testing.T) {
	p := notificationTask(t)
	defer clear(p.tasks)
	p.CPUs = 4
	info := string(p.virtual("/proc/cpuinfo"))
	if strings.Count(info, "model name\t: PodKit Goroutine\n") != p.CPUs ||
		strings.Count(info, "Hardware\t: PodKit Goroutine\n") != 1 {
		t.Fatalf("unexpected /proc/cpuinfo:\n%s", info)
	}
}

func TestGuestCPUAccounting(t *testing.T) {
	p := notificationTask(t)
	defer clear(p.tasks)
	p.CPUs = 2
	p.usage.Busy = make([]time.Duration, p.CPUs)
	p.Affinity = []byte{2}
	now := time.Now()
	p.started = now.Add(-6 * time.Second)
	if fd := p.open("/proc/stat", 0, 0); fd != 0 {
		t.Fatalf("open /proc/stat = %d", fd)
	}
	p.accountCPU(p, now.Add(-25*time.Millisecond), now)
	checkCall(t, p, 0, 62, 0, 0, 0)
	stat := string(p.fds[0].data)
	for _, s := range []string{"cpu  2 0 0 ", "cpu0 0 0 0 ", "cpu1 2 0 0 ", "procs_running 1\n"} {
		if !strings.Contains(stat, s) {
			t.Fatalf("missing %q in %s", s, stat)
		}
	}
	if load := string(p.virtual("/proc/loadavg")); !strings.HasPrefix(load, "0.10 0.02 0.01 1/1 ") {
		t.Fatalf("loadavg = %q", load)
	}
	checkCall(t, p, 0, 179, 0x1000)
	if got := p.Uint64(0x1008); got != uint64(p.usage.Load[0]*65536) {
		t.Fatalf("sysinfo load = %d", got)
	}
}

func TestGuestResidentMemory(t *testing.T) {
	p := notificationTask(t)
	defer clear(p.tasks)
	p.MemoryMiB = 8
	p.Put64(0x1000, 1)
	child := &task{Kernel: p.Kernel, Space: p.Fork()}
	p.tasks[2] = child
	p.tasks[3] = &task{Kernel: p.Kernel, Space: p.Space}
	check := func(want string) {
		t.Helper()
		if got := string(p.virtual("/proc/meminfo")); !strings.Contains(got, "MemAvailable: "+want+" kB\n") {
			t.Fatalf("want %s kB available, got %s", want, got)
		}
	}
	check("8188")
	child.Put64(0x1000, 2)
	check("8184")
}

func TestTerminalReadWithZeroMinimum(t *testing.T) {
	p := notificationTask(t)
	defer clear(p.tasks)
	p.Terminal = newTerminal(1, Command{})
	le.PutUint32(p.Terminal.Attr[12:], 0)
	p.Terminal.Attr[17+6] = 0 // VMIN
	in := newStream()
	p.fds[0] = &file{input: in, tty: true, refs: 1}
	checkCall(t, p, 0, 63, 0, 0x1100, 8)
	p.Terminal.Attr[17+5] = 1 // VTIME
	startRead := func() {
		t.Helper()
		p.waiting = false
		if p.syscall(63, [6]uint64{0, 0x1100, 8}) != 0 || !p.waiting || p.Until.IsZero() {
			t.Fatal("expected timed read")
		}
	}
	startRead()
	p.Until = time.Now().Add(-time.Second)
	checkCall(t, p, 0, 63, 0, 0x1100, 8)
	startRead()
	in.Write([]byte("q"))
	checkCall(t, p, 1, 63, 0, 0x1100, 8)
	if !p.Until.IsZero() || p.Uint64(0x1100) != 'q' {
		t.Fatal("unexpected data or stale timeout")
	}
}
