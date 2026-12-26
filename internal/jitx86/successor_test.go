package jitx86

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func expectCompiledPrefix(t *testing.T, e *Engine, m *memory.Space, pc uint64, want int) {
	t.Helper()
	var b block
	for range compileThreshold {
		b, _ = e.lookup(m, pc, m.CodeIdentity())
	}
	if b.entry == 0 || int(b.count) != want {
		t.Fatalf("block at %x: %+v, want %d instructions", pc, b, want)
	}
}

func TestCompiledSuccessor(t *testing.T) {
	const pc, sp = 0x1000, 0x3000
	// CMP EAX,1; JB target; MOV ECX,42; SYSCALL; target: ADC ECX,1; SYSCALL.
	branch := []byte{0x83, 0xf8, 1, 0x72, 7, 0xb9, 42, 0, 0, 0, 0x0f, 5, 0x83, 0xd1, 1, 0x0f, 5}
	// CALL target; SYSCALL; target: POP RDX; SYSCALL.
	call := []byte{0xe8, 2, 0, 0, 0, 0x0f, 5, 0x5a, 0x0f, 5}
	for _, tt := range []struct {
		name   string
		code   []byte
		target uint64
		prefix int
		eax    uint64
	}{
		{"taken", branch, 12, 2, 0},
		{"fallthrough", branch, 12, 2, 1},
		{"call", call, 7, 1, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := memory.New(1)
			defer m.Release()
			if !m.Map(pc, 4096, memory.Read|memory.Exec, false) || !m.Load(pc, tt.code) ||
				!m.Map(sp-4096, 4096, memory.Read|memory.Write, false) {
				t.Fatal("map")
			}
			e := new(Engine)
			defer e.Close()
			expectCompiledPrefix(t, e, m, pc+tt.target, 1)
			expectCompiledPrefix(t, e, m, pc, tt.prefix)
			if tt.prefix == 2 {
				expectCompiledPrefix(t, e, m, pc+5, 1)
			}
			for budget := tt.prefix; budget <= tt.prefix+1; budget++ {
				c := x86.CPU{RIP: pc, RFLAGS: 0x202}
				c.R[0], c.R[4] = tt.eax, sp
				want := c
				for range budget {
					if err := want.Step(m); err != nil {
						t.Fatal(err)
					}
				}
				// Force the translated CALL to produce its own return value.
				if !m.Put64(sp-8, 0) {
					t.Fatal("reset stack")
				}
				e.Begin()
				got := e.Run(&c, m, budget)
				if got != budget || c.R != want.R || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS {
					t.Fatalf("budget=%d retired=%d rip=%x/%x flags=%x/%x registers=%x/%x", budget, got, c.RIP, want.RIP, c.RFLAGS, want.RFLAGS, c.R, want.R)
				}
				if tt.prefix == 1 && m.Uint64(sp-8) != pc+5 {
					t.Fatal("missing return address")
				}
			}
		})
	}
}

func TestSharedSuccessorColdInSecondSlot(t *testing.T) {
	var cache Cache
	defer cache.Close()
	if !cache.arena.Shareable() {
		t.Skip("separate RW/RX mappings not available")
	}
	m := memory.New(1)
	defer m.Release()
	const pc = 4096
	// MOV EAX, 7; MOV EDX, EAX; SYSCALL.
	if !m.Map(pc, 4096, memory.Read|memory.Exec, false) || !m.Load(pc, []byte{0xb8, 7, 0, 0, 0, 0x89, 0xc2, 0x0f, 5}) {
		t.Fatal("map")
	}
	// Only the first slot sees the suffix in its local visit counters.
	// The second must still see the published entry in the shared cache.
	first, second := cache.Engine(), cache.Engine()
	defer first.Close()
	defer second.Close()
	expectCompiledPrefix(t, first, m, pc+5, 1)
	expectCompiledPrefix(t, second, m, pc, 1)
	c := x86.CPU{RIP: pc}
	if n := second.Run(&c, m, 2); n != 2 || c.RIP != pc+7 || c.R[2] != 7 {
		t.Fatalf("retired=%d rip=%x edx=%d", n, c.RIP, c.R[2])
	}
}
