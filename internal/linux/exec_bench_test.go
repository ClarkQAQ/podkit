package linux

import (
	"context"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func BenchmarkExec(b *testing.B) {
	for _, arch := range []string{"arm64", "amd64"} {
		for _, mode := range []string{"single", "auto"} {
			opts := Options{Platform: "linux/" + arch}
			if mode == "single" {
				opts.CPUs = 1
			}
			b.Run(arch+"/"+mode, func(b *testing.B) { benchmarkExec(b, opts) })
		}
	}
}
func benchmarkExec(b *testing.B, opts Options) {
	fs, err := vfs.Load(testguest.RootFSFor(b, opts.Platform))
	if err != nil {
		b.Fatal(err)
	}
	k, err := New(b.Context(), fs, opts)
	if err != nil {
		b.Fatal(err)
	}
	defer k.Close()
	for _, tc := range []struct {
		name   string
		script string
		want   string
	}{
		{"exec", "/bin/true", ""},
		{"fork", "i=0; while [ $i -lt 128 ]; do /bin/true || exit; i=$((i+1)); done; echo $i", "128"},
		{"sort", "seq 30000 | sort -nr | head -1", "30000"},
		{"gzip", "seq 30000 | gzip | gunzip | tail -1", "30000"},
		{"apk", "apk info -e busybox >/dev/null && echo installed", "installed"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cmd := Command{Path: "/bin/sh", Args: []string{"-c", tc.script}, User: "root"}
			run := func() {
				p, err := k.Spawn(b.Context(), cmd)
				if err != nil {
					b.Fatal(err)
				}
				p.Stdin.Close()
				exit, err := p.Wait()
				out, stderr := p.Output()
				if err != nil || exit.ExitCode != 0 || strings.TrimSpace(string(out)) != tc.want {
					b.Fatalf("exit %+v err %v stdout %q stderr %q", exit, err, out, stderr)
				}
			}
			run()
			b.ReportAllocs()
			before := k.Stats()
			for b.Loop() {
				run()
			}
			after := k.Stats()
			b.ReportMetric(float64(after.Native-before.Native)/float64(b.N), "native/op")
			b.ReportMetric(float64(after.Interpreted-before.Interpreted)/float64(b.N), "interpreted/op")
			b.ReportMetric(float64(after.Compiled-before.Compiled)/float64(b.N), "compiled/op")
			b.ReportMetric(float64(after.CompileNanos-before.CompileNanos)/float64(b.N), "compile-ns/op")
			b.ReportMetric(float64(after.Blocks-before.Blocks)/float64(b.N), "blocks/op")
		})
	}
}

func TestChildExitWakesWaiter(t *testing.T) {
	k := &Kernel{tasks: map[int]*task{}}
	parent := &task{Kernel: k, taskState: taskState{ID: 1, Group: 1}, wake: make(chan struct{}, 1)}
	child := &task{Kernel: k, taskState: taskState{ID: 2, Group: 2, Parent: 1}}
	k.tasks[1], k.tasks[2] = parent, child
	if parent.wait(-1, 0, 0, 0) != 0 || !parent.waiting {
		t.Fatal("parent did not wait for child exit")
	}
	child.exit(0, 0, nil)
	select {
	case <-parent.wake:
	default:
		t.Fatal("wait4 left asleep after child exit")
	}
	checkCall(t, parent, 2, 260, 2)
	checkCall(t, parent, -10, 260, 2)
}

func TestPipeReadWriteWake(t *testing.T) {
	p := socketTask(t, nil)
	p.wake = make(chan struct{}, 1)
	checkCall(t, p, 0, 59, 0x1100)
	r, w := p.Uint64(0x1100)&0xffffffff, p.Uint64(0x1100)>>32
	s := p.fds[int(r)].input
	block := func(op, fd, n uint64) {
		t.Helper()
		p.waiting, p.streamChange = false, nil
		if got := p.syscall(op, [6]uint64{fd, 0x2000, n}); got != 0 || !p.waiting || p.streamChange == nil {
			t.Fatalf("syscall %d: got %d waiting=%t", op, got, p.waiting)
		}
	}
	awake := func() {
		t.Helper()
		select {
		case <-p.streamChange:
		default:
			t.Fatal("pipe waiter did not wake")
		}
	}
	block(63, r, 1)
	if n, err := s.Write(make([]byte, pipeSize)); err != nil || n != pipeSize {
		t.Fatal(n, err)
	}
	awake()
	block(64, w, 2)
	checkCall(t, p, 1, 63, r, 0x2000, 1)
	awake()
	block(64, w, 2) // <= PIPE_BUF requires enough space for the full write.
	checkCall(t, p, 1, 63, r, 0x2000, 1)
	awake()
	checkCall(t, p, 2, 64, w, 0x2000, 2)
	block(64, w, 1)
	checkCall(t, p, 0, 57, r)
	awake()
	checkCall(t, p, -32, 64, w, 0x2000, 1)
}

func TestStreamInputBeforeSubscription(t *testing.T) {
	p := &task{wake: make(chan struct{}, 1)}
	s := newStream()
	s.Write([]byte("x"))
	p.waitStream(s, 0)
	select {
	case <-p.wake:
	default:
		t.Fatal("host input arriving before subscription was lost")
	}
}

func TestLazyStackMappingSyscalls(t *testing.T) {
	p := socketTask(t, nil)
	if !p.Stack(0x8000, 8192) {
		t.Fatal("stack reservation")
	}
	checkCall(t, p, 0, 179, 0x1100)
	if p.Uint64(0x1100+40) != p.MaxPages-6 {
		t.Fatal("sysinfo did not account for stack pages")
	}
	checkCall(t, p, 0, 232, 0x8000, 8192, 0x1200)
	if p.Uint64(0x1200) != 0 || len(sortedPages(p.Space)) != 6 || len(p.Pages) != 4 {
		t.Fatal("untouched stack pages should be mapped but not resident")
	}
	checkCall(t, p, 0x8000, 216, 0x8000, 8192, 4096, 0, 0)
	if !p.Free(0x9000, 4096) || !p.Put64(0x8000, 1) {
		t.Fatal("remap of untouched stack range")
	}
}

func TestFileBufferZeroDevice(t *testing.T) {
	p := socketTask(t, nil)
	fd := p.open("/tmp/x", 0x42, 0600)
	p.Put64(0x1100, 99)
	checkCall(t, p, 8, 64, uint64(fd), 0x1100, 8)
	zero := p.open("/dev/zero", 0, 0)
	checkCall(t, p, 8, 63, uint64(zero), 0x1100, 8)
	if p.Uint64(0x1100) != 0 {
		t.Fatal("zero device exposed previous file transfer")
	}
}

func TestSchedulerProgressUnderLoad(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	fs, err := vfs.Load(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	k, err := New(ctx, fs, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	run := func(script string) *Process {
		t.Helper()
		p, err := k.Spawn(ctx, Command{Path: "/bin/sh", Args: []string{"-c", script}})
		if err != nil {
			t.Fatal(err)
		}
		p.Stdin.Close()
		return p
	}
	// Both processes must remain runnable while a third forks a pipeline
	// transferring more than one pipe buffer.
	for range 2 {
		p := run("echo ready; while :; do :; done")
		defer p.Signal("KILL")
		var line [6]byte
		if _, err := io.ReadFull(p.Stdout, line[:]); err != nil || string(line[:]) != "ready\n" {
			t.Fatal(string(line[:]), err)
		}
	}
	p := run("head -c 262144 /dev/zero | wc -c")
	exit, err := p.Wait()
	out, stderr := p.Output()
	if err != nil || exit != (Exit{}) || strings.TrimSpace(string(out)) != "262144" {
		t.Fatalf("exit %+v err %v stdout %q stderr %q", exit, err, out, stderr)
	}
}

func TestSharedAnonymousReservationSurvivesFork(t *testing.T) {
	p := socketTask(t, nil)
	v := p.mmap(0, 4096, 0, 0x21, 0, 0)
	if v <= 0 {
		t.Fatal(v)
	}
	a := uint64(v)
	child := p.Space.Fork()
	if p.Pointer(a, 1, true) != 0 || child.Pointer(a, 1, false) != 0 {
		t.Fatal("PROT_NONE accessible")
	}
	if !p.Protect(a, 4096, 3) || !p.Put64(a, 77) || child.Pointer(a, 1, false) != 0 {
		t.Fatal("parent protection change escaped to the child")
	}
	if !child.Protect(a, 4096, 3) || child.Uint64(a) != 77 || !child.Put64(a, 42) || p.Uint64(a) != 42 {
		t.Fatal("anonymous MAP_SHARED lost backing object across fork")
	}
}

func TestSharedMappingKeepsTranslationAfterTruncate(t *testing.T) {
	p := socketTask(t, nil)
	fd := p.open("/tmp/mapped", 0x42, 0600)
	f := p.fds[int(fd)].node
	if err := f.Truncate(4096); err != nil {
		t.Fatal(err)
	}
	addr := uint64(p.mmap(0, 4096, 3, 1, uint64(fd), 0))
	ptr := p.Pointer(addr, 8, true)
	if ptr == 0 || !p.Put64(addr, 123) {
		t.Fatal("initial mapping")
	}
	if err := f.Truncate(0); err != nil || p.Uint64(addr) != 0 {
		t.Fatal("stale data after truncate", err)
	}
	if _, err := f.WriteAt([]byte{99}, 0); err != nil {
		t.Fatal(err)
	}
	alias := uint64(p.mmap(0, 4096, 3, 1, uint64(fd), 0))
	if ptr != p.Pointer(alias, 8, true) || p.Uint64(addr) != 99 || !p.Put64(alias, 25) || p.Uint64(addr) != 25 {
		t.Fatal("shared translations no longer alias after regrowth")
	}
}

func TestReleaseSpaceWaitsForLastThread(t *testing.T) {
	p := socketTask(t, nil)
	if !p.Put64(0x1100, 27) {
		t.Fatal("initialize")
	}
	peer := &task{Kernel: p.Kernel, Space: p.Space, taskState: taskState{ID: 2, Group: 1}}
	p.tasks[1], p.tasks[2] = p, peer
	p.releaseSpace()
	if p.Space != nil || peer.Uint64(0x1100) != 27 {
		t.Fatal("reclaimed an address space still used by a CLONE_VM peer")
	}
	s := peer.Space
	peer.releaseSpace()
	if s.Pages != nil {
		t.Fatal("last thread did not release the address space")
	}
	delete(p.tasks, 1)
	delete(p.tasks, 2)
}

func TestContinueDoesNotScheduleHostCommand(t *testing.T) {
	p := &task{stopHost: func() {}}
	p.signal(19)
	p.signal(18)
	if p.canRun() {
		t.Fatal("SIGCONT scheduled a host command as guest code")
	}
}

func TestSchedulerStopContinueAndRestart(t *testing.T) {
	root := testguest.Open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fs, err := vfs.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(ctx, fs, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	spawn := func(script string) *Process {
		t.Helper()
		p, err := k.Spawn(ctx, Command{Path: "/bin/sh", Args: []string{"-c", script}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	finish := func(p *Process, want string) {
		t.Helper()
		exit, err := p.Wait()
		out, stderr := p.Output()
		if err != nil || exit != (Exit{}) || string(out) != want || len(stderr) != 0 {
			t.Fatalf("exit %+v err %v output %q stderr %q", exit, err, out, stderr)
		}
	}
	p := spawn("echo ready; read word; echo \"$word\"")
	var line [6]byte
	if _, err := io.ReadFull(p.Stdout, line[:]); err != nil || string(line[:]) != "ready\n" {
		t.Fatal(string(line[:]), err)
	}
	if err := p.Signal("STOP"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(p.Stdin, "resume\n"); err != nil {
		t.Fatal(err)
	}
	finish(spawn("echo peer"), "peer\n")
	select {
	case <-p.done:
		t.Fatal("stopped process ran after input became available")
	default:
	}
	if err := p.Signal("CONT"); err != nil {
		t.Fatal(err)
	}
	finish(p, "resume\n")
	finish(spawn("echo restart"), "restart\n")
}

func TestMovedPagesSurviveReuse(t *testing.T) {
	p := socketTask(t, nil)
	if !p.Put64(0x1000, 123) || !p.Put64(0x2000, 456) {
		t.Fatal("initialize")
	}
	if got := p.remap(0x1000, 8192, 8192, 3, 0x2000); got != -22 {
		t.Fatal("overlap", got)
	}
	ptr := p.Pointer(0x1000, 8, true)
	version := p.Version
	if got := p.remap(0x1000, 8192, 12288, 3, 0x8000); got != 0x8000 {
		t.Fatal("move", got)
	}
	if p.Version == version || p.Pointer(0x1000, 8, true) != 0 || p.Pointer(0x8000, 8, true) != ptr {
		t.Fatal("remap did not transfer the mapping")
	}
	if !p.Map(0x1000, 8192, 3, false) || !p.Put64(0x1000, 1) || !p.Put64(0x2000, 2) {
		t.Fatal("reuse")
	}
	if p.Uint64(0x8000) != 123 || p.Uint64(0x9000) != 456 || p.Uint64(0xa000) != 0 {
		t.Fatal("remapped data changed after reuse")
	}
}

func TestSharedAddressSpaceCOWTranslations(t *testing.T) {
	p := socketTask(t, nil)
	if !p.Map(0x6000, 4096, 5, false) || !p.Put64(0x1000, 11) {
		t.Fatal("initialize")
	}
	// LDR X0,[X1]; STR X2,[X1]; LDR X3,[X1]; B .
	var code [16]byte
	for i, op := range []uint32{0xf9400020, 0xf9000022, 0xf9400023, 0x14000000} {
		le.PutUint32(code[i*4:], op)
	}
	if !p.Load(0x6000, code[:]) {
		t.Fatal("load code")
	}
	child := p.Fork()
	p.Policy = 5 // SCHED_IDLE
	p.X[1], p.X[2] = 0x1000, 22
	peer := *p
	for _, task := range []*task{p, &peer} {
		var err error
		task.engine, err = p.translations.Engine()
		if err != nil {
			t.Fatal(err)
		}
		defer task.engine.Close()
	}
	run := func(thread *task, pc, want uint64) {
		t.Helper()
		before := p.stats.Native + p.stats.Interpreted
		thread.PC = pc
		thread.tick()
		retired := p.stats.Native + p.stats.Interpreted - before
		if thread.Exited || thread.X[3] != want || retired < 512 || retired >= 576 {
			t.Fatalf("pc=%#x read=%d want=%d instructions=%d err=%v", pc, thread.X[3], want, retired, thread.failure)
		}
	}
	run(&peer, 0x6008, 11) // Cache the original read mapping in the peer.
	run(p, 0x6000, 22)
	if p.X[0] != 11 || child.Uint64(0x1000) != 11 {
		t.Fatal("direct COW write changed the forked process")
	}
	run(&peer, 0x6008, 22)
}
