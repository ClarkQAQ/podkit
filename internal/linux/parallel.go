package linux

import (
	"runtime"
	"sync"
	"time"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/jitx86"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

// Avoid waking workers for adjacent I/O-bound processes. Threads sharing
// an address space can synchronize in user mode even in their first turn.
const parallelThreshold = 4096

// An execution slot has exclusive use of one translation arena, including
// during compilation, branch patching and rollover. The scheduler runs slot
// zero itself. Other slots are allocated only for actual concurrent work.
type executionPool struct {
	slots []*executionSlot
	busy  []bool
	join  sync.WaitGroup
}

type executionSlot struct {
	ready chan struct{}
	cache *jit.Cache
	xjit  *jitx86.Engine

	task     *task
	view     memory.View
	waiting  bool
	serial   bool
	quantum  int
	executed int
	native   int
	elapsed  time.Duration
}

func (k *Kernel) addSlot() {
	p := &k.parallel
	s := &executionSlot{cache: &k.translations}
	if len(p.slots) != 0 {
		s.cache = new(jit.Cache)
		s.ready = make(chan struct{}, 1)
		k.wg.Go(func() {
			for range s.ready {
				s.run()
				p.join.Done()
			}
		})
	}
	p.slots = append(p.slots, s)
}

func (p *executionPool) stop() {
	for _, s := range p.slots {
		if s.ready != nil {
			close(s.ready)
			s.ready = nil
		}
	}
}

func (p *executionPool) release() {
	for i, s := range p.slots {
		if i > 0 {
			s.cache.Close()
			if s.xjit != nil {
				s.xjit.Close()
			}
		}
	}
	p.slots = nil
}

func (p *executionPool) availableCPU(t *task) int {
	cpu := t.processor()
	for range t.CPUs {
		if !p.busy[cpu] && t.allowedCPU(cpu) {
			return cpu
		}
		cpu = (cpu + 1) % t.CPUs
	}
	return -1
}

// runParallel returns the number of queue entries consumed. A single
// runnable task stays on the normal tick path, with no worker handoff.
func (k *Kernel) runParallel(cursor int) int {
	limit := min(runtime.GOMAXPROCS(0), k.CPUs, len(k.queue)-cursor)
	if limit < 2 {
		return 1
	}
	p := &k.parallel
	if p.busy == nil {
		p.busy = make([]bool, k.CPUs)
	}
	first := k.queue[cursor]
	cpu := first.processor()
	p.busy[cpu] = true
	n, advance := 1, 1
	for i := cursor + 1; i < len(k.queue) && n < limit; i++ {
		t := k.queue[i]
		if t.Exited || t.ctx.Err() != nil || !t.DetachUntil.IsZero() && !time.Now().Before(t.DetachUntil) {
			break
		}
		if !t.canRun() {
			continue
		}
		if t.waiting {
			// canRun may have consumed the wake event. Run the pending
			// syscall directly at the next turn instead of dispatching it.
			t.retry = time.Time{}
			t.eventWait = false
			break
		}
		id := p.availableCPU(t)
		// A pinned thread can displace a flexible one to a free CPU.
		if id < 0 && t.allowedCPU(cpu) {
			if spare := p.availableCPU(first); spare >= 0 {
				id, cpu = cpu, spare
				p.busy[id], p.busy[cpu] = false, true
			}
		}
		if id < 0 {
			break // leave a pinned task first in line for the next round
		}
		if len(p.slots) == 0 {
			k.addSlot()
		}
		if n == len(p.slots) {
			k.addSlot()
		}
		t.Processor = id + 1
		p.busy[id] = true
		p.slots[n].task = t
		n++
		advance = i - cursor + 1
	}
	p.busy[cpu] = false
	if n == 1 {
		return 1
	}
	first.Processor = cpu + 1
	p.slots[0].task = first
	slots := p.slots[:n]
	for _, s := range slots {
		t := s.task
		p.busy[t.Processor-1] = false
		s.waiting = t.waiting
		s.serial = false
		s.quantum, s.executed, s.native, s.elapsed = 0, 0, 0, 0
		if !t.Exited && !t.suspended() {
			t.streamChange = nil
			s.quantum = t.prepareTick()
			// Amortize dispatch for compute-bound native code. A trap
			// still stops this CPU immediately.
			if t.computing && !t.Interpret {
				s.quantum *= 8
			}
		}
	}
	// Signal delivery and asynchronous I/O can change another thread's
	// mappings. Finish all preparation before lending the page tables.
	for _, s := range slots {
		t := s.task
		if t.Exited || t.suspended() || s.quantum == 0 {
			s.quantum = 0
			continue
		}
		if t.engine != nil && t.engine.Cache != s.cache {
			engine, err := s.cache.Engine()
			if err != nil {
				s.serial = true
				continue
			}
			k.stats.collect(t.engine)
			t.engine.Close()
			t.engine = engine
		}
		if t.isX86() && !t.Interpret && s.xjit == nil {
			if s == slots[0] {
				s.xjit = k.x86Engine()
			} else {
				s.xjit = k.xcache.Engine()
			}
		}
		if t.X86 != nil {
			s.view = t.Space.ViewWithRights(t.X86.PKRU)
		} else {
			s.view = t.Space.View()
		}
	}
	p.join.Add(n - 1)
	for _, s := range slots[1:] {
		s.ready <- struct{}{}
	}
	slots[0].run()
	p.join.Wait()
	for _, s := range slots {
		t := s.task
		k.stats.Native += uint64(s.native)
		k.stats.Interpreted += uint64(s.executed - s.native)
		t.computing = s.executed >= parallelThreshold
		begin := time.Now().Add(-s.elapsed)
		// A trap or mapping fault left PC on the uncommitted instruction.
		// Another task's syscall may have exited or stopped this thread.
		if s.executed < s.quantum && !t.Exited && !t.suspended() {
			if t.X86 != nil {
				t.UseKeyRights(t.X86.PKRU)
			}
			if s.serial {
				t.runSerial(s.quantum)
			} else {
				t.runSerial(1)
			}
		}
		t.finishTurn(s.waiting, begin)
		s.task, s.view = nil, memory.View{}
	}
	return advance
}

// No kernel operations, address-space changes or shared counters are
// permitted between dispatch and join.
func (s *executionSlot) run() {
	if s.quantum == 0 || s.serial {
		return
	}
	start := time.Now()
	t := s.task
	if t.isX86() {
		s.runX86()
	} else {
		s.runARM64()
	}
	s.elapsed = time.Since(start)
}

func (s *executionSlot) runARM64() {
	t := s.task
	if t.engine != nil {
		if t.compiled != t.CodeVersion {
			t.engine.Invalidate()
			t.compiled = t.CodeVersion
		} else if t.mapped != t.Version {
			t.engine.InvalidateMemory()
		}
		t.mapped = t.Version
	}
	for s.executed < s.quantum {
		if t.engine != nil {
			n := t.engine.RunBudget(&t.CPU, &s.view, s.quantum-s.executed)
			s.executed += n
			s.native += n
			if n != 0 && (s.executed >= s.quantum || t.engine.ColdCode() == nil) {
				continue
			}
		}
		op, ok := s.view.Fetch(t.PC)
		if !ok || arm64.NeedsSerialStep(op) || t.Step(op, &s.view) != nil {
			return
		}
		s.executed++
	}
}

// Yield at a compiled block boundary when the remaining budget is too
// small. Only a real trap or fault needs a serial step after the join.
func (s *executionSlot) runX86() {
	t := s.task
	if t.X86Trace != nil {
		return
	}
	c := t.X86
	c.RIP = t.PC
	defer t.syncX86()
	j := s.xjit
	if j != nil {
		j.Begin()
	}
	for s.executed < s.quantum {
		if j != nil {
			done, fallback := j.RunUntilFallback(c, &s.view, s.quantum-s.executed)
			s.executed += done
			s.native += done
			if !fallback {
				s.quantum = s.executed
				return
			}
		}
		if c.StepParallel(&s.view) != nil {
			return
		}
		s.executed++
	}
}
