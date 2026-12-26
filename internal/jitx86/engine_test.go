package jitx86

import (
	"encoding/hex"
	"fmt"
	"sync"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

type nativePage [4096]byte

func (m *nativePage) Read(p uint64, b []byte) bool {
	if p >= 4096 || len(b) > len(m)-int(p) {
		return false
	}
	copy(b, m[p:])
	return true
}
func (m *nativePage) Write(p uint64, b []byte) bool {
	if p >= 4096 || len(b) > len(m)-int(p) {
		return false
	}
	copy(m[p:], b)
	return true
}
func (m *nativePage) FetchByte(p uint64) (byte, bool) {
	if p >= 4096 {
		return 0, false
	}
	return m[p], true
}

func nativeBlock(t *testing.T, arena *jit.Arena, src string) (uintptr, []insn) {
	t.Helper()
	raw, err := hex.DecodeString(src)
	if err != nil {
		t.Fatal(err)
	}
	var block []insn
	pc := uint64(0x7f000578c0)
	for len(raw) > 0 {
		i, err := x86.Decode(raw)
		if err != nil {
			t.Fatalf("%x: %v", raw, err)
		}
		block = append(block, insn{pc, i})
		raw = raw[i.Len:]
		pc += uint64(i.Len)
	}
	var compiler emitter
	code, n := compiler.emit(block, false)
	if n != len(block) {
		t.Fatalf("%s: emitted %d of %d", src, n, len(block))
	}
	entry := arena.Publish(code)
	if entry == 0 {
		t.Fatal("cannot publish code")
	}
	return entry, block
}

func TestSliceStopsAtCompiledBlock(t *testing.T) {
	const pc = 0x1000
	m := memory.New(1)
	defer m.Release()
	// add rax, 1; jmp pc
	if !m.Map(pc, 4096, 5, false) || !m.Load(pc, []byte{0x48, 0x83, 0xc0, 1, 0xeb, 0xfa}) {
		t.Fatal("map code")
	}
	e := new(Engine)
	defer e.Close()
	for range compileThreshold - 1 {
		if n, fallback := e.RunUntilFallback(&x86.CPU{RIP: pc}, m, 3); n != 0 || !fallback {
			t.Fatalf("cold block returned %d, %v", n, fallback)
		}
	}
	c := x86.CPU{RIP: pc}
	for _, test := range []struct {
		budget, retired int
		fallback        bool
	}{{3, 2, false}, {1, 0, true}, {4, 4, false}, {0, 0, false}, {16385, 16384, false}} {
		before, blocks := c.R[0], e.Blocks
		n, fallback := e.RunUntilFallback(&c, m, test.budget)
		if n != test.retired || fallback != test.fallback || c.RIP != pc || c.R[0]-before != uint64(n/2) {
			t.Fatalf("budget %d returned %d, %v at %#x, added %d", test.budget, n, fallback, c.RIP, c.R[0]-before)
		}
		if got := e.Blocks - blocks; got != uint64(n/2) {
			t.Fatalf("budget %d retired %d instructions in %d blocks", test.budget, n, got)
		}
	}
}

func TestSliceReturnsSyscallAfterNativePrefix(t *testing.T) {
	const pc = 0x1000
	m := memory.New(1)
	defer m.Release()
	// mov eax, 39; syscall
	if !m.Map(pc, 4096, 5, false) || !m.Load(pc, []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05}) {
		t.Fatal("map code")
	}
	e := new(Engine)
	defer e.Close()
	for range compileThreshold - 1 {
		e.Run(&x86.CPU{RIP: pc}, m, 2)
	}
	c := x86.CPU{RIP: pc}
	n, fallback := e.RunUntilFallback(&c, m, 2)
	if n != 1 || !fallback || c.RIP != pc+5 || c.R[0] != 39 {
		t.Fatalf("returned %d, %v at %#x, rax=%d", n, fallback, c.RIP, c.R[0])
	}
	if err := c.Step(m); err != x86.ErrSyscall || c.RIP != pc+7 {
		t.Fatalf("syscall at %#x returned %v", c.RIP, err)
	}
}

func TestCodeRewriteAndRevert(t *testing.T) {
	m := memory.New(1)
	if !m.Map(0x1000, 4096, 7, false) {
		t.Fatal("map")
	}
	defer m.Release()
	e := new(Engine)
	defer e.Close()
	const pc = 0x1001
	for k, step := range []byte{1, 2, 1} {
		if !m.Write(pc, []byte{0x48, 0x83, 0xc0, step, 0xeb, 0xfa}) {
			t.Fatal("write code")
		}
		c := x86.CPU{RIP: pc, RFLAGS: 0x202}
		e.Begin()
		for remaining := 100; remaining > 0; {
			n := e.Run(&c, m, remaining)
			remaining -= n
			if remaining != 0 {
				if err := c.Step(m); err != nil {
					t.Fatal(err)
				}
				remaining--
			}
		}
		if c.R[0] != uint64(step)*50 || c.RIP != pc || e.Compiled != uint64(min(2, k+1)) {
			t.Fatalf("stage %d RIP=%x RAX=%d compiled=%d", k, c.RIP, c.R[0], e.Compiled)
		}
	}
	if !m.Protect(4096, 4096, 1) {
		t.Fatal("protect")
	}
	c := x86.CPU{RIP: pc}
	if n := e.Run(&c, m, 100); n != 0 {
		t.Fatalf("stale execution after mprotect: %d", n)
	}
}

func TestDataMappingAfterFork(t *testing.T) {
	m := memory.New(1)
	if !m.Map(4096, 4096, 5, false) || !m.Load(4096, []byte{0x48, 0x8b, 0x07, 0x48, 0x83, 0xc0, 1, 0x48, 0x89, 0x07, 0xeb, 0xf4}) || !m.Map(8192, 4096, 3, false) || !m.Put64(8192, 10) {
		t.Fatal("map")
	}
	defer m.Release()
	e := new(Engine)
	defer e.Close()
	run := func(m *memory.Space) {
		e.Begin()
		c := x86.CPU{RIP: 4096, RFLAGS: 0x202}
		c.R[7] = 8192
		for remaining := 160; remaining > 0; {
			n := e.Run(&c, m, remaining)
			remaining -= n
			if remaining > 0 {
				if err := c.Step(m); err != nil {
					t.Fatal(err)
				}
				remaining--
			}
		}
	}
	run(m)
	child := m.Fork()
	defer child.Release()
	run(child)
	if m.Uint64(8192) != 50 || child.Uint64(8192) != 90 || e.Blocks == 0 {
		t.Fatalf("parent=%d child=%d blocks=%d", m.Uint64(8192), child.Uint64(8192), e.Blocks)
	}
}

func TestParallelTranslationReuse(t *testing.T) {
	var cache Cache
	defer cache.Close()
	if !cache.arena.Shareable() {
		t.Skip("separate RW/RX mappings not available")
	}
	var slots [8]*Engine
	var group sync.WaitGroup
	for j := range slots {
		slots[j] = cache.Engine()
		group.Go(func() {
			e := slots[j]
			defer e.Close()
			m := memory.New(1)
			defer m.Release()
			step := byte(1 + j%2)
			if !m.Map(0, 4096, 5, false) || !m.Load(0, []byte{0x48, 0x83, 0xc0, step, 0xeb, 0xfa}) {
				t.Error("map")
				return
			}
			c := x86.CPU{RFLAGS: 0x202}
			for remaining := 8192; remaining > 0; {
				remaining -= e.Run(&c, m, remaining)
				if remaining != 0 {
					if err := c.Step(m); err != nil {
						t.Error(err)
						return
					}
					remaining--
				}
			}
			if c.R[0] != 4096*uint64(step) {
				t.Errorf("slot %d: %d", j, c.R[0])
			}
		})
	}
	group.Wait()
	var compiled uint64
	for _, e := range slots {
		compiled += e.Compiled
	}
	if compiled != 2 {
		t.Fatalf("compiled %d times for two code page variants", compiled)
	}
}

// The producer publishes data before its sequence number. A consumer
// reading the sequence first cannot observe older data, even when only
// one side runs translated code.
func TestMessagePassing(t *testing.T) {
	for _, native := range [][2]bool{{true, true}, {true, false}, {false, true}} {
		t.Run(fmt.Sprintf("%t-%t", native[0], native[1]), func(t *testing.T) {
			m := memory.New(1)
			defer m.Release()
			if !m.Map(4096, 4096, 5, false) || !m.Map(8192, 4096, 3, false) || !m.Put64(8192, 0) {
				t.Fatal("map")
			}
			// inc rax / mov [rdi],rax / mov [rdi+64],rax
			// mov rcx,[rdi+64] / mov rax,[rdi]
			code := [2][]byte{{0x48, 0xff, 0xc0, 0x48, 0x89, 0x07, 0x48, 0x89, 0x47, 64, 0x0f, 5}, {0x48, 0x8b, 0x4f, 64, 0x48, 0x8b, 0x07, 0x0f, 5}}
			for j, b := range code {
				if !m.Load(uint64(4096+32*j), b) {
					t.Fatal("load")
				}
			}
			var cache Cache
			defer cache.Close()
			view := m.View()
			var group sync.WaitGroup
			start := make(chan struct{})
			for side, useJIT := range native {
				group.Go(func() {
					c := x86.CPU{RFLAGS: 0x202}
					c.R[7] = 8192
					engine := cache.Engine()
					defer engine.Close()
					<-start
					for range 20000 {
						c.RIP = uint64(4096 + 32*side)
						n := 3 - side
						if useJIT {
							n -= engine.Run(&c, &view, n)
						}
						for range n {
							if err := c.StepParallel(&view); err != nil {
								t.Error(err)
								return
							}
						}
						if side == 1 && c.R[0] < c.R[1] {
							t.Errorf("data=%d sequence=%d", c.R[0], c.R[1])
							return
						}
					}
					if useJIT && engine.Blocks == 0 {
						t.Error("no native execution")
					}
				})
			}
			close(start)
			group.Wait()
			if m.Uint64(8192) != 20000 || m.Uint64(8256) != 20000 {
				t.Fatal("lost writes")
			}
		})
	}
}

func testTranslation(read, write uint64) translation {
	line := translation{read: read, write: write}
	if read != 0 {
		line.readTag = translationTag(0)
	}
	if write != 0 {
		line.writeTag = translationTag(0)
	}
	return line
}
