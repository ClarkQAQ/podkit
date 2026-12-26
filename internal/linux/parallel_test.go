package linux

import (
	"runtime"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func cpuGroup(t testing.TB, opts Options, code ...uint32) *Kernel {
	t.Helper()
	k, err := New(t.Context(), vfs.New(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	m := memory.New(1)
	if !m.Map(0, memory.PageSize, memory.Read|memory.Write|memory.Exec, false) ||
		!m.Map(4096, memory.PageSize, memory.Read|memory.Write, false) || !m.Put64(4096, 0) {
		t.Fatal("map")
	}
	for i, op := range code {
		if !m.Put32(uint64(i)*4, op) {
			t.Fatal("code")
		}
	}
	for range 2 {
		p := &task{Kernel: k, Space: m, ctx: k.ctx}
		p.ID, p.Group = k.pid(), 1
		if p.isX86() {
			m.ReadExec = true
			p.X86 = &x86.CPU{PKRU: initialPKRU, RFLAGS: 0x202}
		} else if !k.Interpret {
			p.engine, err = k.translations.Engine()
			if err != nil {
				t.Fatal(err)
			}
		}
		k.tasks[p.ID] = p
		k.queue = append(k.queue, p)
	}
	return k
}

func requireParallel(t *testing.T) {
	t.Helper()
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("requires two host CPUs")
	}
}

func TestParallelGuestOverlap(t *testing.T) {
	requireParallel(t)
	for _, interpret := range []bool{false, true} {
		mode := "jit"
		if interpret {
			mode = "interpreter"
		}
		t.Run(mode, func(t *testing.T) {
			// Each thread raises a flag, samples its peer, and lowers its
			// flag before the first scheduling boundary. Serial turns can
			// never observe the other flag set, even with CPU migration.
			k := cpuGroup(t, Options{CPUs: 2, Interpret: interpret},
				0xb9000002, // STR W2, [X0]
				0xb9400023, // LDR W3, [X1]
				0x2a0300a5, // ORR W5, W5, W3
				0x71000484, // SUBS W4, W4, #1
				0x54ffffa1, // B.NE -12
				0xb900001f, // STR WZR, [X0]
				0xd4000001, // SVC getpid
			)
			deadline := time.Now().Add(2 * time.Second)
			for attempt := 0; time.Now().Before(deadline); attempt++ {
				for i, p := range k.queue {
					p.PC = 0
					p.X[0], p.X[1] = 4096+uint64(i)*64, 4096+uint64(1-i)*64
					p.X[2], p.X[4], p.X[5], p.X[8] = 1, 3500, 0, 172
					if !interpret && p.computing {
						p.X[4] = 30000
					}
				}
				if n := k.runParallel(0); n != 2 {
					t.Fatalf("scheduled %d", n)
				}
				for _, p := range k.queue {
					if p.PC != 28 || p.Exited || p.X[0] != 1 || p.Uint64(4096) != 0 || p.Uint64(4160) != 0 {
						t.Fatalf("attempt=%d tid=%d pc=%#x return=%d", attempt, p.ID, p.PC, p.X[0])
					}
				}
				if k.queue[0].X[5]|k.queue[1].X[5] == 1 {
					if !interpret && (k.parallel.slots[0].native == 0 || k.parallel.slots[1].native == 0) {
						t.Fatal("overlap did not execute both native engines")
					}
					return
				}
				runtime.Gosched()
			}
			t.Fatal("guest user-mode intervals did not overlap")
		})
	}
}

func TestParallelAMD64Overlap(t *testing.T) {
	requireParallel(t)
	code := []byte{
		0x89, 0x17, // MOV [RDI], EDX
		0x8b, 0x06, // MOV EAX, [RSI]
		0x41, 0x09, 0xc0, // OR R8D, EAX
		0xff, 0xc9, // DEC ECX
		0x75, 0xf7, // JNZ -9
		0xc7, 0x07, 0, 0, 0, 0, // MOV [RDI], 0
		0xb8, 39, 0, 0, 0, // MOV EAX, getpid
		0x0f, 0x05, // SYSCALL
	}
	for _, interpret := range []bool{false, true} {
		k := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 2, Interpret: interpret})
		if !k.queue[0].Write(0, code) {
			t.Fatal("write AMD64 code")
		}
		for deadline := time.Now().Add(2 * time.Second); ; runtime.Gosched() {
			for i, p := range k.queue {
				p.PC = 0
				r := &p.X86.R
				r[7], r[6], r[2], r[1], r[8] = 4096+uint64(i)*64, 4096+uint64(1-i)*64, 1, 3500, 0
			}
			k.runParallel(0)
			for _, p := range k.queue {
				if p.PC != uint64(len(code)) || p.Exited || p.X86.R[0] != 1 || p.Uint64(4096) != 0 || p.Uint64(4160) != 0 {
					t.Fatalf("tid=%d pc=%#x return=%d failure=%v", p.ID, p.PC, p.X86.R[0], p.failure)
				}
			}
			if k.queue[0].X86.R[8]|k.queue[1].X86.R[8] == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no AMD64 overlap, interpreter=%t", interpret)
			}
		}
	}
}

func TestParallelExclusiveStores(t *testing.T) {
	requireParallel(t)
	k := cpuGroup(t, Options{CPUs: 2},
		0xc85ffc01, // LDAXR X1, [X0]
		0x91000421, // ADD X1, X1, #1
		0xc802fc01, // STLXR W2, X1, [X0]
		0x35ffffa2, // CBNZ W2, -12
		0xf1000463, // SUBS X3, X3, #1
		0x54ffff61, // B.NE -20
		0x14000000, // B .
	)
	const count = 5000
	for _, p := range k.queue {
		p.X[0], p.X[3] = 4096, count
	}
	for range 128 {
		k.runParallel(0)
		if k.queue[0].X[3]|k.queue[1].X[3] == 0 {
			break
		}
	}
	if got := k.queue[0].Uint64(4096); got != 2*count {
		t.Fatalf("counter=%d, want %d", got, 2*count)
	}
}

func TestParallelPinnedMigration(t *testing.T) {
	requireParallel(t)
	k := cpuGroup(t, Options{CPUs: 2}, 0x14000000)
	a, b := k.queue[0], k.queue[1]
	if a.rseq(4096, 32, 0, 0xd428bc00) != 0 || a.Uint64(4096) != 0 {
		t.Fatal("initial rseq CPU")
	}
	b.Affinity = []byte{1}
	if k.runParallel(0) != 2 || b.processor() != 0 || a.processor() != 1 || a.Uint64(4096) != 1<<32|1 {
		t.Fatal("rseq did not follow the migrated thread")
	}
	if k.usage.Busy[0] == 0 || k.usage.Busy[1] == 0 {
		t.Fatal("missing vCPU accounting")
	}
}

func TestParallelAffinityAndCOW(t *testing.T) {
	requireParallel(t)
	k := cpuGroup(t, Options{}, 0xf9000001, 0x14000000) // STR X1, [X0]; B .
	if k.CPUs != runtime.GOMAXPROCS(0) {
		t.Fatalf("default CPUs=%d", k.CPUs)
	}
	a, b := k.queue[0], k.queue[1]
	a.Affinity, b.Affinity = []byte{1}, []byte{1}
	if k.runParallel(0) != 1 || len(k.parallel.slots) != 0 {
		t.Fatal("dispatched two tasks pinned to one CPU")
	}
	a.X[0], a.X[1] = 4096, 1
	a.tick() // prime the original writable TLB entry
	b.Space = a.Fork()
	b.Affinity = []byte{2}
	a.PC, a.X[1], b.X[0], b.X[1] = 0, 2, 4096, 3
	if k.runParallel(0) != 2 || a.processor() != 0 || b.processor() != 1 {
		t.Fatal("affinity was not honored")
	}
	if a.Uint64(4096) != 2 || b.Uint64(4096) != 3 {
		t.Fatal("parallel write escaped its private mapping")
	}
	if !b.Put32(0, 0xf9000002) {
		t.Fatal("rewrite child code")
	}
	a.PC, b.PC, b.X[2] = 0, 0, 4
	k.runParallel(0)
	if a.Uint64(4096) != 2 || b.Uint64(4096) != 4 {
		t.Fatal("reused a stale executable page")
	}
}

func TestSingleCPUUsesDirectPath(t *testing.T) {
	k := cpuGroup(t, Options{CPUs: 1}, 0x91000400, 0x17ffffff) // ADD X0,X0,#1; B -4
	if k.runParallel(0) != 1 || len(k.parallel.slots) != 0 {
		t.Fatal("single CPU allocated parallel workers")
	}
	for _, p := range k.queue {
		p.tick()
		if p.X[0] == 0 || p.processor() != 0 || p.engine.Cache != &k.translations {
			t.Fatal("single CPU did not execute directly")
		}
	}
}

func TestParallelSnapshot(t *testing.T) {
	requireParallel(t)
	k := cpuGroup(t, Options{CPUs: 2}, 0x91000421, 0xf9000001, 0x17fffffe) // ADD; STR; B -8
	k.mu.Lock()
	tasks := k.queue
	k.queue = nil
	for i, p := range tasks {
		p.X[0] = 4096 + uint64(i)*64
		k.start(p)
	}
	k.mu.Unlock()
	waitForRun := func(k *Kernel) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); ; runtime.Gosched() {
			if k.Stats().Native != 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("native threads did not make progress")
			}
		}
	}
	waitForRun(k)
	shared := shm.NewSynchronized(k.FS, k.MemoryLock())
	defer shared.Close()
	img, err := k.Snapshot(t.Context(), shared, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReadImage(img, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Spaces) != 1 || len(state.Tasks) != 2 {
		t.Fatal("snapshot lost shared thread memory")
	}
	statePage := state.Pages[state.Spaces[0].Pages[4096].Index-1].Data
	for _, task := range state.Tasks {
		c := task.State
		counter := le.Uint64(statePage[c.X[0]-4096:])
		if counter == 0 || c.X[1] != counter && !(c.PC == 4 && c.X[1] == counter+1) {
			t.Fatalf("inconsistent snapshot pc=%#x x1=%d memory=%d", c.PC, c.X[1], counter)
		}
	}
	fs, err := vfs.Restore(state.FS)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := New(t.Context(), fs, Options{CPUs: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Restore(state); err != nil {
		t.Fatal(err)
	}
	waitForRun(restored)
}

func TestParallelAMD64BlockBoundary(t *testing.T) {
	k := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 2})
	p := k.queue[0]
	// ADD RAX,1; JMP 0.
	if !p.Write(0, []byte{0x48, 0x83, 0xc0, 1, 0xeb, 0xfa}) {
		t.Fatal("write AMD64 code")
	}
	j := k.x86Engine()
	s := executionSlot{task: p, view: p.Space.View(), xjit: j}
	for range 16 {
		p.PC = 0
		s.executed, s.native, s.quantum = 0, 0, 2
		s.runX86()
	}
	for _, tt := range []struct {
		budget, retired, native int
		pc                      uint64
	}{
		{3, 2, 2, 0}, {4, 4, 4, 0}, {1, 1, 0, 4},
	} {
		p.PC, p.X86.R[0] = 0, 0
		s.executed, s.native, s.quantum = 0, 0, tt.budget
		s.runX86()
		if s.executed != tt.retired || s.native != tt.native || s.executed != s.quantum || p.PC != tt.pc || p.X86.R[0] != uint64((tt.retired+1)/2) {
			t.Fatalf("budget %d: retired %d native %d quantum %d pc=%x rax=%d", tt.budget, s.executed, s.native, s.quantum, p.PC, p.X86.R[0])
		}
	}
}
