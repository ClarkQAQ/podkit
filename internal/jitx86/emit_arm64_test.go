package jitx86

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"runtime"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestARM64NativeDifferential(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	rng := rand.New(rand.NewPCG(27, 5))
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := new(tlb)
	table.pages[0] = testTranslation(base, base)
	for _, src := range []string{
		"4839d87012", "4839d87112", "4839d87212", "4839d87312", "4839d87412", "4839d87512", "4839d87612", "4839d87712", "4839d87812", "4839d87912", "4839d87a12", "4839d87b12", "4839d87c12", "4839d87d12", "4839d87e12", "4839d87f12", "f30f6f07", "0f1107", "0f1607", "66480f6ec7", "66480f7ec3", "f20f1107", "f20f1007", "660fefc1", "4801d8", "48c1e00d", "48c1e807", "48d1f8", "c1f809", "d1e0", "48d1e8", "480fafc3", "0fafc3", "486bc349", "6bc3f1", "4883470801", "480f4ec3", "410f9fc0", "4839d80f9407", "48f7d8", "48f7d0", "4893", "480f45c3", "4839c07f12", "01d8", "6601d8", "00dc", "4883c0fe", "4829d8", "48ffcb", "fecc", "4839c37f12",
		"410fb6c6", "450fb7c7", "4489c0", "4589d0", "41b8ffffffff", "450fb600", "418b00",
		"458d4001", "4d8d44c000", "458d44c000", "458d40f0", "4981e8001000004839d8", "4983e8ff4539c8",
		"4100c0", "4400c1", "4180e8ff", "413a00", "4939d8740341ffc0",
		"0fb6c4", "0fbec4", "480fbec4", "4863c0", "41b9ffffffff", "48c7c1ffffffff", "498d4488ff", "488d05d4ffffff", "4889d84989c04989c1",
		"488b3f", "48893f", "480fb63f", "488b04ce", "488904ce", "488b7ccf08", "48897ccf08", "678b04ce",
		"488b07", "488907", "8b07", "8a27", "66418b00", "488b5cce08", "64488b042528000000", "488b074883c001488907", "ff20",
		"50", "5b", "54", "5c", "6aff", "c3", "e812345678", "e901000000", "ffd0",
		"4811d8", "4819d8", "481307", "481b07", "481107", "4883d0ff", "83d800", "83d0ff", "4883d801",
		"c02701", "c02f02", "48c13f03", "48d327", "d327", "d33f",
		"c1c101", "c1ca01", "48c1c00b", "48c1ca39", "c1c21f", "48c1c101", "48c1c901",
		"480fa4d83e", "480facd83e", "0fa4d801", "0facd801", "0fa4d820", "480facd840", "f2480f2ac0", "f20f2ac0", "f20f2a07", "f20f58c1", "f20f5907", "f20f5cc1", "0f1807", "a4", "660f6cc1", "660f6dc8", "660f14c1", "0f2807", "0f2907", "660f6f07", "660f7f07",
		"4d89e54d01ec4d89e0", "4589e54531ed", "4d29e4", "664531ed", "4829c0", "30e4", "4829d84839c8", "488b07488b4f08", "48894708488907",
		"415489d841554531e44156", "554889e54154", "f00fb10f", "f0480fb10f", "f0090f", "f048830701",
		"4809d8", "4821d8", "4831d8", "4885d8",
		"480fa3c8", "0fa3c8", "660fa3c8", "480fbae033", "0fba670c0a", "660fba270c",
		"48d3e0", "48d3e8", "48d3f8", "d3e0", "d3e8", "d3f8", "66d3e0", "66d3e8", "66d3f8",
		"d2e0", "d2ec", "d2fc", "c0e804", "c0f80f", "c0e40a", "66c1e806", "66c1e711",
		"48d3e04809d8", "48d3e04831d2", "d2e04839d3", "0fa3c87211",
	} {
		entry, blk := nativeBlock(t, &arena, src)
		for round := range 64 {
			cpu := x86.CPU{RIP: blk[0].pc, RFLAGS: (rng.Uint64() & 0xcd5) | 0x202, FS: 120}
			for j := range cpu.R {
				cpu.R[j] = rng.Uint64()
			}
			cpu.R[4], cpu.R[6], cpu.R[7] = 128, 24, 64
			if src != "458d44c000" {
				cpu.R[8] = 32
			}
			cpu.R[1] = uint64(round)
			if src == "ff20" {
				cpu.R[0] = 128
			}
			for j := 0; j < 600; j++ {
				mem[j] = byte(rng.Uint32())
			}
			for j := range cpu.XMM[:2] {
				for k := range cpu.XMM[j] {
					cpu.XMM[j][k] = byte(rng.Uint32())
				}
			}
			if (src == "f00fb10f" || src == "f0480fb10f") && round%2 == 0 {
				binary.LittleEndian.PutUint64(mem[64:], cpu.R[0])
			}
			want, wantMem := cpu, *mem
			for j := range blk {
				if err := want.Execute(&blk[j].inst, &wantMem); err != nil {
					t.Fatal(src, err)
				}
			}
			got := enter(entry, &cpu, table)
			diff := cpu.RFLAGS ^ want.RFLAGS
			switch src {
			case "4809d8", "4821d8", "4831d8", "4885d8", "48d3e0":
				diff &^= x86.AF
			}
			if src == "48d3e0" && round > 1 {
				diff &^= x86.OF
			}
			if got != len(blk) || cpu.RIP != want.RIP || cpu.R != want.R || cpu.XMM != want.XMM || diff != 0 || *mem != wantMem {
				t.Fatalf("%s round %d done=%d mem=%t\n%s\ngot  rip=%x reg=%x flags=%x\nwant rip=%x reg=%x flags=%x", src, round, got, *mem == wantMem, blk[0].inst.String(), cpu.RIP, cpu.R, cpu.RFLAGS, want.RIP, want.R, want.RFLAGS)
			}
		}
	}
}

func TestARM64NativeFaultBoundary(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, v := range []struct {
		src         string
		size, write uint64
	}{{"48ffcb488907", 8, 1}, {"48ffcb8b07", 4, 0}, {"48ffcb458b00", 4, 0}, {"48ffcb50", 8, 1}, {"48ffcbc3", 8, 0}} {
		entry, blk := nativeBlock(t, &arena, v.src)
		for _, addr := range []uint64{0, 0x1235000, 4095, ^uint64(0)} {
			var table tlb
			cpu := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203}
			cpu.R[7], cpu.R[4], cpu.R[8] = addr, addr, addr
			if v.src == "48ffcb50" {
				cpu.R[4] += 8
			}
			want := cpu
			if err := want.Execute(&blk[0].inst, nil); err != nil {
				t.Fatal(err)
			}
			if got := enter(entry, &cpu, &table); got != 1 || cpu != want || table.addr != addr || table.size != v.size || table.write != v.write {
				t.Fatalf("%s %#x: retired %d request=%x,%d,%d rip=%x flags=%x want=%x", v.src, addr, got, table.addr, table.size, table.write, cpu.RIP, cpu.RFLAGS, want.RFLAGS)
			}
		}
	}
}

func TestARM64BackedgeBudget(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	entry, b := nativeBlock(t, &arena, "48ffc975fb")
	for _, budget := range []uint64{2, 5, 16, 255, 2048} {
		table := tlb{budget: budget, fast: new([32768]fastEntry)}
		c := x86.CPU{RIP: b[0].pc, RFLAGS: 0x203}
		c.R[1] = 101
		done := enter(entry, &c, &table)
		want := min(budget/2, 101)
		if uint64(done) != 2*want || c.R[1] != 101-want || table.blocks != want || c.RFLAGS&x86.CF == 0 {
			t.Fatalf("budget=%d retired=%d rcx=%d blocks=%d flags=%x", budget, done, c.R[1], table.blocks, c.RFLAGS)
		}
		next := b[0].pc
		if want == 101 {
			next += 5
		}
		if c.RIP != next {
			t.Fatalf("RIP %#x, want %#x", c.RIP, next)
		}
	}
}

func TestScalarCompare(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, src := range []string{"660f2fc1", "660f2ec1", "0f2fc1", "0f2ec1", "660f2fc1770a"} {
		entry, blk := nativeBlock(t, &arena, src)
		for _, l := range []float64{-100, -0.5, 0, 1, math.Inf(1), math.NaN()} {
			for _, r := range []float64{-3, 0, 1, 2, math.Inf(1), math.NaN()} {
				cpu := x86.CPU{RIP: blk[0].pc, RFLAGS: 0xed7, MXCSR: 0x1f80}
				for j, f := range []float64{l, r} {
					if src[0] == '6' {
						binary.LittleEndian.PutUint64(cpu.XMM[j][:], math.Float64bits(f))
					} else {
						binary.LittleEndian.PutUint32(cpu.XMM[j][:], math.Float32bits(float32(f)))
					}
				}
				want := cpu
				count := len(blk)
				if math.IsNaN(l) || math.IsNaN(r) {
					count = 0
				}
				for j := range count {
					if err := want.Execute(&blk[j].inst, new(nativePage)); err != nil {
						t.Fatal(err)
					}
				}
				if got := enter(entry, &cpu, new(tlb)); got != count || cpu.RIP != want.RIP || cpu.RFLAGS != want.RFLAGS || cpu.MXCSR != want.MXCSR {
					t.Fatalf("%s %g %g got %d flags %x want %d flags %x", src, l, r, got, cpu.RFLAGS, count, want.RFLAGS)
				}
			}
		}
	}
}

func TestARM64PreciseAlignmentAndDirection(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	host := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := new(tlb)
	table.pages[0] = testTranslation(host, host)
	for _, raw := range []string{"0f2807", "0f2907", "660f6f07", "660f7f07"} {
		entry, blk := nativeBlock(t, &arena, raw)
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0xed7}
		c.R[7] = 3
		c.XMM[0][0] = 56
		old, before := c, *mem
		if got := enter(entry, &c, table); got != 0 || c != old || *mem != before || table.size != 0 {
			t.Fatalf("%s misaligned access committed", raw)
		}
	}
	entry, blk := nativeBlock(t, &arena, "a4")
	for _, df := range []uint64{0, x86.DF} {
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203 | df}
		c.R[6], c.R[7] = 48, 80
		mem[48], mem[80] = 17, 0
		want, data := c, *mem
		if err := want.Execute(&blk[0].inst, &data); err != nil {
			t.Fatal(err)
		}
		if got := enter(entry, &c, table); got != 1 || c.R != want.R || c.RFLAGS != want.RFLAGS || *mem != data {
			t.Fatal("MOVSB", df)
		}
	}
}

func TestARM64FollowedBranchFault(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	const start = 0x4200
	var compiler emitter
	for _, tc := range []struct {
		opcode byte
		flags  uint64
		next   uint64
		count  int
	}{
		{0xeb, 0x203, start - 8, 1},
		{0x75, 0x203, start - 8, 1},
		{0x75, 0x243, start + 2, 1},
	} {
		jump, _ := x86.Decode([]byte{tc.opcode, 0xf6})
		load, _ := x86.Decode([]byte{0x48, 0x8b, 0x07})
		block := []insn{{start, jump}, {start - 8, load}}
		code, n := compiler.emit(block, false)
		if n != 2 {
			t.Fatal("not fused")
		}
		entry := arena.Publish(code)
		table := new(tlb)
		c := x86.CPU{RIP: start, RFLAGS: tc.flags}
		c.R[7] = 0x3450
		got := enter(entry, &c, table)
		if got != tc.count || c.RIP != tc.next || c.RFLAGS != tc.flags || (table.size == 8) != (tc.next == start-8) {
			t.Fatal(tc, got, c.RIP, table.size)
		}
	}
}

func TestARM64StackGroups(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	host := uint64(uintptr(unsafe.Pointer(mem)))
	table := new(tlb)
	table.pages[0] = testTranslation(host, host)
	for _, raw := range []string{
		"505341544157415f415c5b58c3", // push and pop both register banks, then return
		"5051535a5858",               // repeated destination
		"5450555d585c",               // RSP is handled separately
	} {
		entry, blk := nativeBlock(t, &arena, raw)
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0xed7}
		for i := range c.R {
			c.R[i] = 0x1020304050607000 + uint64(i)
		}
		c.R[4] = 4088
		want, data := c, *mem
		for j := range blk {
			if err := want.Execute(&blk[j].inst, &data); err != nil {
				t.Fatal(err)
			}
		}
		if got := enter(entry, &c, table); got != len(blk) || c.R != want.R || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS || *mem != data {
			t.Fatalf("%s stack group retired %d, rip=%x rsp=%x, want rip=%x rsp=%x", raw, got, c.RIP, c.R[4], want.RIP, want.R[4])
		}
	}
	for _, raw := range []string{"5053", "585bc3"} {
		entry, blk := nativeBlock(t, &arena, raw)
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203}
		c.R[4] = 4088
		if raw == "5053" {
			c.R[4] = 4104
		}
		old, before := c, *mem
		table.size = 0
		if got := enter(entry, &c, table); got != 0 || c != old || *mem != before || table.size == 0 {
			t.Fatalf("%s crossing page changed state", raw)
		}
	}
}

func TestARM64Repeat(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	host := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := tlb{fast: new([32768]fastEntry)}
	table.pages[0] = testTranslation(host, host)
	for _, src := range []string{"f3a4", "f3aa", "f3ab"} {
		entry, b := nativeBlock(t, &arena, src)
		for _, tc := range []struct{ count, src, dst, budget, flags uint64 }{
			{0, 5000, 5000, 1, x86.DF}, {1, 128, 245, 1, 0}, {2, 128, 129, 2, 0}, {4, 128, 125, 4, 0},
			{16, 128, 131, 16, 0}, {17, 128, 130, 20, 0}, {39, 128, 128, 40, 0}, {64, 128, 3840, 64, 0},
			{64, 128, 3841, 64, 0}, {32, 4090, 16, 32, 0}, {32, 300, 4095, 32, 0}, {16, 128, 280, 15, 0},
			{4, 128, 256, 4, x86.DF}, {^uint64(0), 0, 1, 64, 0},
		} {
			for k := range mem {
				mem[k] = byte(k * 31)
			}
			c := x86.CPU{RIP: b[0].pc, RFLAGS: 0x243 | tc.flags}
			c.R[0], c.R[1], c.R[6], c.R[7] = 0x12345678, tc.count, tc.src, tc.dst
			want, data := c, *mem
			table.budget = tc.budget
			width := uint64(1)
			if src == "f3ab" {
				width = 4
			}
			n := max(tc.count, 1)
			if tc.count != 0 && (tc.count > tc.budget || tc.flags != 0 || tc.dst+width*tc.count > 4096 || src == "f3a4" && tc.src+tc.count > 4096) {
				n = 0
			}
			for range n {
				if err := want.Execute(&b[0].inst, &data); err != nil {
					t.Fatal(err)
				}
			}
			if got := enter(entry, &c, &table); got != int(n) || c.R != want.R || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS || *mem != data {
				t.Fatalf("%s %+v retired=%d/%d R=%x/%x mem=%v", src, tc, got, n, c.R, want.R, *mem == data)
			}
		}
	}
}

func TestARM64DirectEdge(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	target, _ := nativeBlock(t, &arena, "48ffc3")
	const pc uint64 = 0x7f000578c0
	for _, distance := range []byte{0, 16} {
		jump, _ := x86.Decode([]byte{0x0f, 0x85, 2, distance, 0, 0})
		a := emitter{entry: arena.Next(), targets: map[uint16]block{0x8c0: {target, 1}}}
		code, _ := a.emit([]insn{{pc - 8, jump}}, false)
		entry := arena.Publish(code)
		for _, budget := range []uint64{1, 2, 3} {
			for _, flags := range []uint64{0x203, 0x243} {
				c := x86.CPU{RIP: pc - 8, RFLAGS: flags}
				table := tlb{budget: budget, fast: new([32768]fastEntry)}
				want, next := 1, pc
				if flags&x86.ZF != 0 {
					next -= 2
				} else if distance != 0 {
					next += 4096
				} else if budget > 1 {
					want = 2
					next += 3
				}
				if n := enter(entry, &c, &table); n != want || table.blocks != uint64(want) || c.RIP != next || c.R[3] != uint64(want-1) {
					t.Fatalf("pc=%x budget=%d flags=%x retired=%d blocks=%d RIP=%x", pc, budget, flags, n, table.blocks, c.RIP)
				}
			}
		}
	}
}

func TestARM64ForwardEdgeBudgetAndFault(t *testing.T) {
	m := memory.New(1)
	defer m.Release()
	if !m.Map(0x1000, 4096, 5, false) || !m.Load(0x1000, []byte{0x90, 0x0f, 5}) ||
		!m.Load(0x1100, []byte{0xe9, 0xfb, 0, 0, 0}) ||
		!m.Load(0x1200, []byte{0x48, 0xff, 0xc3, 0x48, 0x8b, 0x07, 0x0f, 5}) {
		t.Fatal("map")
	}
	e := new(Engine)
	defer e.Close()
	if !e.arena.Shareable() {
		t.Skip("no writable alias")
	}
	compile := func(pc uint64) block {
		t.Helper()
		for range compileThreshold {
			if b, ok := e.lookup(m, pc, m.CodeIdentity()); ok && b.entry != 0 {
				return b
			}
		}
		t.Fatalf("no block at %x", pc)
		return block{}
	}
	compile(0x1000)
	jump := compile(0x1100)
	compile(0x1200)
	for _, budget := range []uint64{1, 2, 3, 4} {
		table := tlb{budget: budget, fast: new([32768]fastEntry)}
		c := x86.CPU{RIP: 0x1100, RFLAGS: 0x203}
		c.R[7] = 0x3000
		n := enter(jump.entry, &c, &table)
		if budget < 3 {
			if n != 1 || c.RIP != 0x1200 || c.R[3] != 0 || table.size != 0 || table.blocks != 1 {
				t.Fatalf("budget=%d n=%d rip=%x", budget, n, c.RIP)
			}
		} else if n != 2 || c.RIP != 0x1203 || c.R[3] != 1 || table.size != 8 || table.addr != 0x3000 || table.blocks != 2 {
			t.Fatalf("budget=%d n=%d rip=%x fault=%x blocks=%d", budget, n, c.RIP, table.addr, table.blocks)
		}
	}
}

func TestARM64GroupedAccessBoundary(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, tc := range []struct {
		src   string
		addr  uint64
		write uint64
	}{
		{"488b07488b4f08", 4088, 0},
		{"48894708488907", 4088, 1},
		{"415489d841554531e44156", 4112, 1},
	} {
		entry, blk := nativeBlock(t, &arena, tc.src)
		table := new(tlb)
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203}
		c.R[7], c.R[4] = tc.addr, tc.addr
		before := c
		if n := enter(entry, &c, table); n != 0 || c != before || table.addr != 4088 || table.size <= 8 || table.write != tc.write {
			t.Fatalf("%s n=%d addr=%x size=%d write=%d", tc.src, n, table.addr, table.size, table.write)
		}
	}
}

func TestARM64DeferredFlags(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	rng := rand.New(rand.NewPCG(87, 441))
	for _, src := range []string{
		"4839d872204831c9", "4839d874204883fa03", "4801d870204839ca", "4829d876204885c9",
		"4885d874204801d1", "09d879204829d1", "31d87f2031c9", "20dc742031d2", "388f04000000722031c9",
	} {
		entry, blk := nativeBlock(t, &arena, src)
		mem := new(nativePage)
		var pin runtime.Pinner
		pin.Pin(mem)
		table := new(tlb)
		table.pages[0] = testTranslation(uint64(uintptr(unsafe.Pointer(&mem[0]))), 0)
		for pass := range 128 {
			c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x202 | rng.Uint64()&0xcd5}
			for i := range 4 {
				c.R[i] = rng.Uint64()
			}
			if pass%2 == 0 {
				c.R[0] = c.R[3]
			}
			mem[4] = byte(rng.Uint32())
			want := c
			n := 0
			for k := range blk {
				if want.RIP != blk[k].pc {
					break
				}
				if err := want.Execute(&blk[k].inst, mem); err != nil {
					t.Fatal(err)
				}
				n++
			}
			if got := enter(entry, &c, table); got != n || c.R != want.R || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS {
				t.Fatalf("src=%s retired=%d/%d RIP=%x/%x flags=%x/%x", src, got, n, c.RIP, want.RIP, c.RFLAGS, want.RFLAGS)
			}
		}
		pin.Unpin()
	}
}

func TestARM64TranslationAliases(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	entry, blk := nativeBlock(t, &arena, "488b07")
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	table := new(tlb)
	table.pages[0] = testTranslation(uint64(uintptr(unsafe.Pointer(&mem[0]))), 0)
	for _, addr := range []uint64{4089, 4096, 0x100000, 1 << 48, ^uint64(4095), ^uint64(0)} {
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203}
		c.R[7] = addr
		before := c
		if got := enter(entry, &c, table); got != 0 || c != before || table.addr != addr || table.size != 8 || table.write != 0 {
			t.Fatalf("addr=%x retired=%d fault=%x/%d", addr, got, table.addr, table.size)
		}
	}
}

func TestARM64LoadHints(t *testing.T) {
	const pc, addr = 0x1000, 0x3000
	m := memory.New(4)
	defer m.Release()
	code := []byte{0x48, 0x8b, 0x07, 0x0f, 5, 0x48, 0x89, 0x07, 0x0f, 5}
	if !m.Map(pc, 4096, memory.Read|memory.Exec, false) || !m.Load(pc, code) || !m.Map(addr, 4096, memory.Read|memory.Write, false) || !m.Put64(addr, 7) {
		t.Fatal("map")
	}
	child := m.Fork()
	defer child.Release()
	e := new(Engine)
	defer e.Close()
	e.BeginSpace(m)
	e.current.run = hintThreshold
	c := x86.CPU{RIP: pc, RFLAGS: 0x203}
	c.R[7] = addr
	load := func(want uint64) {
		t.Helper()
		c.RIP = pc
		if n := runUntilNative(t, e, &c, m, 1); n != 1 || c.R[0] != want {
			t.Fatalf("load retired %d, got %d, want %d", n, c.R[0], want)
		}
	}
	load(7)
	slot := (pc ^ pc>>11) & (hintSlots - 1)
	tbl := e.activeTable()
	if tbl.hints[0][slot].tag != ^uint64(addr) {
		t.Fatal("missing read hint")
	}
	// A PC hit remains valid even after the address-indexed entry is displaced.
	tbl.pages[addr>>12] = translation{}
	load(7)
	if tbl.pages[addr>>12].readTag != 0 {
		t.Fatal("missed cached translation")
	}
	// The write detaches the parent's old page within the same turn.
	c.RIP, c.R[0] = pc+5, 9
	if n := runUntilNative(t, e, &c, m, 1); n != 1 || child.Uint64(addr) != 7 || m.Uint64(addr) != 9 {
		t.Fatal("COW store")
	}
	load(9)
	reject := func(rip, ptr uint64) {
		t.Helper()
		c.RIP, c.R[7] = rip, ptr
		before := c
		if n := e.Run(&c, m, 1); n != 0 || c != before {
			t.Fatalf("fault at %x changed state", ptr)
		}
	}
	reject(pc, addr+4095)
	reject(pc+5, addr+4095)
	reject(pc, ^uint64(0)-7)
	reject(pc, addr+4096)
	if !m.Protect(addr, 4096, memory.Read) {
		t.Fatal("protect")
	}
	e.BeginSpace(m)
	reject(pc+5, addr)
	c.R[7] = addr
	load(9)
}
