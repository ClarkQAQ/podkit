package jitx86

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestAMD64ReusesCompiledSuffix(t *testing.T) {
	const pc = 0x2000
	m := memory.New(1)
	defer m.Release()
	// ADD sets carry. The suffix overwrites flags after moving the result.
	raw := []byte{0x83, 0xc0, 1, 0x48, 0x89, 0xc2, 0x83, 0xf8, 3, 0xf, 5}
	if !m.Map(pc, 4096, 7, false) || !m.Write(pc, raw) {
		t.Fatal("map program")
	}
	e := new(Engine)
	defer e.Close()
	compile := func(addr uint64) block {
		var b block
		for range compileThreshold {
			b, _ = e.lookup(m, addr, m.CodeIdentity())
		}
		if b.entry == 0 {
			t.Fatal("missing block")
		}
		return b
	}
	for _, value := range []byte{3, 0, 3} {
		if !m.Write(pc+8, []byte{value}) {
			t.Fatal("write")
		}
		suffix, head := compile(pc+3), compile(pc)
		if suffix.count != 2 || head.count != 1 {
			t.Fatalf("head=%d suffix=%d", head.count, suffix.count)
		}
		for budget := 1; budget <= 3; budget++ {
			table := tlb{budget: uint64(budget)}
			cpu := x86.CPU{RIP: pc, RFLAGS: 0x202}
			cpu.R[0] = 0xffffffff
			want := cpu
			count, blocks := 1, uint64(1)
			if budget == 3 {
				count, blocks = 3, 2
			}
			for range count {
				if err := want.Step(m); err != nil {
					t.Fatal(err)
				}
			}
			if got := enter(head.entry, &cpu, &table); got != count || cpu != want || table.blocks != blocks {
				t.Fatalf("value=%d budget=%d retired=%d/%d blocks=%d flags=%x/%x pc=%x/%x", value, budget, got, count, table.blocks, cpu.RFLAGS, want.RFLAGS, cpu.RIP, want.RIP)
			}
		}
	}
}

func TestAMD64LinkedMiss(t *testing.T) {
	const pc = 0x1000
	m := memory.New(1)
	defer m.Release()
	// INC RAX; ADD EDX,1; MOV ECX,[RDI]. The load has no translation.
	if !m.Map(pc, 4096, 5, false) || !m.Load(pc, []byte{0x48, 0xff, 0xc0, 0x83, 0xc2, 1, 0x8b, 0x0f, 0xf, 5}) {
		t.Fatal("map program")
	}
	e := new(Engine)
	defer e.Close()
	var b block
	for _, start := range []uint64{pc + 3, pc} {
		for range compileThreshold {
			b, _ = e.lookup(m, start, m.CodeIdentity())
		}
	}
	if b.entry == 0 || b.count != 1 {
		t.Fatalf("missing prefix: %+v", b)
	}
	c := x86.CPU{RIP: pc, RFLAGS: 0x203}
	c.R[7] = 0x4000
	want := c
	for range 2 {
		if err := want.Step(m); err != nil {
			t.Fatal(err)
		}
	}
	table := tlb{budget: 3}
	if n := enter(b.entry, &c, &table); n != 2 || table.blocks != 2 || table.addr != 0x4000 || table.size != 4 || c != want {
		t.Fatalf("retired=%d blocks=%d addr=%x size=%d rip=%x", n, table.blocks, table.addr, table.size, c.RIP)
	}
}
