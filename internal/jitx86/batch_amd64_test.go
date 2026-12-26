package jitx86

import (
	"encoding/binary"
	"math/rand/v2"
	"runtime"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestAMD64BatchedDifferential(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(mem)))
	table := new(tlb)
	table.pages[0] = testTranslation(ptr, ptr)
	rng := rand.New(rand.NewPCG(187, 881))
	for _, src := range []string{
		"50415341544155", "5b5d415c415d", "5b5d415c415dc3", // pushes, pops and return
		"415789f041564531ed4155415c415e415f", "5089e353", "54505b5c", // intervening instructions and RSP aliases
		"4889470848891748894ff8", "4889470448890f", "488b4708488b17488b4ff8", // reverse and overlapping moves
		"488b4708488b3f488b17", "8a67088a4704", // changed base, byte destinations
		"4883f8004889d1488bd84839d3", "4829c04883f900", "4839c848ffc048ffca", // flag consumers
		"0fb00f", "660fb10f", "0fb10f", "480fb10f", "f0480fb10f", // CMPXCHG
	} {
		entry, blk := nativeBlock(t, &arena, src)
		for round := range 64 {
			c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x202 | rng.Uint64()&0xcd5}
			for j := range c.R {
				c.R[j] = rng.Uint64()
			}
			c.R[4], c.R[7] = 256, 128
			for j := 0; j < 320; j++ {
				mem[j] = byte(rng.Uint32())
			}
			binary.LittleEndian.PutUint64(mem[128:], 192)
			if round&1 == 0 {
				c.R[0] = 192 | uint64(round)<<48
				if round&2 == 0 {
					c.R[0] = 192
				}
			}
			want, wantMem := c, *mem
			for j := range blk {
				if err := want.Execute(&blk[j].inst, &wantMem); err != nil {
					t.Fatal(src, err)
				}
			}
			got := enter(entry, &c, table)
			if got != len(blk) || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS || c.R != want.R || *mem != wantMem {
				t.Fatalf("%s round %d retired %d/%d RIP=%x/%x flags=%x/%x registers=%t data=%t", src, round, got, len(blk), c.RIP, want.RIP, c.RFLAGS, want.RFLAGS, c.R == want.R, *mem == wantMem)
			}
		}
	}
}

func TestAMD64SpanFaults(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(mem)))
	for _, tc := range []struct {
		src             string
		sp, base, write uint64
	}{
		{"5089f353", 8, 128, 1}, // crossing below the bottom of the address space
		{"5859", 4088, 128, 0},
		{"48894708488917", 256, 4088, 1},
		{"488b07488b4f08", 256, 4088, 0},
	} {
		entry, blk := nativeBlock(t, &arena, tc.src)
		var table tlb
		table.pages[0] = testTranslation(ptr, ptr)
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203}
		c.R[0], c.R[4], c.R[7] = 42, tc.sp, tc.base
		before := c
		if n := enter(entry, &c, &table); n != 0 || c != before || *mem != (nativePage{}) || table.size != 16 || table.write != tc.write {
			t.Fatalf("%s retired=%d request=%x/%d/%d", tc.src, n, table.addr, table.size, table.write)
		}
	}
}

func TestAMD64BiasedTranslation(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(mem)))
	binary.LittleEndian.PutUint64(mem[4088:], 42)
	entry, blk := nativeBlock(t, &arena, "488b07")
	for i := range uint64(256) {
		base := ^uint64(4095) - i*4096
		tag := translationTag(base)
		if tag == 0 || tag == translationTag(base^(1<<20)) {
			t.Fatalf("invalid tag %x for %x", tag, base)
		}
		var table tlb
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x202}
		c.R[7] = base + 4088
		if n := enter(entry, &c, &table); n != 0 || table.addr != c.R[7] || table.size != 8 {
			t.Fatalf("empty slot hit for %x", base)
		}
		table.size = 0
		table.pages[base>>12&255] = translation{readTag: tag, read: ptr}
		if n := enter(entry, &c, &table); n != 1 || c.R[0] != 42 {
			t.Fatalf("valid load failed for %x", base)
		}
	}
}

func TestAMD64RMWCollision(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(mem)))
	entry, blk := nativeBlock(t, &arena, "48ff07") // INC [RDI]
	for _, line := range []translation{
		{translationTag(1 << 20), ptr, translationTag(0), ptr},
		{translationTag(0), ptr + 16, translationTag(0), ptr},
	} {
		var table tlb
		table.pages[0] = line
		c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x202}
		before := c
		if n := enter(entry, &c, &table); n != 0 || c != before || *mem != (nativePage{}) || table.size != 8 || table.write != 0 {
			t.Fatalf("invalid read authorization, retired=%d size=%d write=%d", n, table.size, table.write)
		}
	}
}

func TestAMD64LinkedBudget(t *testing.T) {
	const pc = 0x1000
	m := memory.New(1)
	defer m.Release()
	// JMP +6 to a separately compiled MOV EAX,42.
	if !m.Map(pc, 4096, 5, false) || !m.Load(pc, []byte{0xeb, 6, 0, 0, 0, 0, 0, 0, 0xb8, 42, 0, 0, 0, 0x0f, 5}) {
		t.Fatal("map program")
	}
	e := new(Engine)
	defer e.Close()
	var first block
	for range compileThreshold {
		e.lookup(m, pc+8, m.CodeIdentity())
	}
	page := e.pages[pc]
	page.visits[8] = 0 // force a link instead of inline expansion
	for range compileThreshold {
		first, _ = e.lookup(m, pc, m.CodeIdentity())
	}
	if first.entry == 0 || first.count != 1 {
		t.Fatal("missing linked branch")
	}
	for _, n := range []int{1, 2} {
		table := tlb{budget: uint64(n), fast: new([32768]fastEntry)}
		c := x86.CPU{RIP: pc, RFLAGS: 0x202}
		if got := enter(first.entry, &c, &table); got != n || table.blocks != uint64(n) || c.RIP != pc+8+uint64(n-1)*5 || c.R[0] != 42*uint64(n-1) {
			t.Fatalf("budget=%d retired=%d blocks=%d rip=%x rax=%d", n, got, table.blocks, c.RIP, c.R[0])
		}
	}
}

func TestAMD64LinkedBounds(t *testing.T) {
	b := emitter{entry: 0x500000000, first: 0x2000, targets: make(map[uint16]block)}
	for _, dst := range []block{
		{b.entry - (1 << 31), 1},
		{b.entry + (1 << 32), 1},
		{b.entry - 128, 127},
	} {
		b.targets[8] = dst
		b.jump(b.first+8, 1)
		if len(b.code) != 0 {
			t.Fatalf("out of range link to %+v", dst)
		}
	}
}

func TestAMD64FollowedBranch(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	var compiler emitter
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(mem)))
	const pc = 0x4280
	for _, tc := range []struct {
		branch, op []byte
		fault      bool
	}{
		{[]byte{0xe8, 11, 0, 0, 0}, []byte{0x58}, false}, // call then pop return address
		{[]byte{0xeb, 14}, []byte{0x48, 0x8b, 7}, true},
		{[]byte{0x75, 14}, []byte{0x48, 0x8b, 7}, true},
		{[]byte{0x75, 14}, []byte{0x83, 0xc3, 3}, false}, // side exit needs original flags
	} {
		cmp, _ := x86.Decode([]byte{0x83, 0xf8, 1})
		branch, _ := x86.Decode(tc.branch)
		op, _ := x86.Decode(tc.op)
		blk := []insn{{pc - 3, cmp}, {pc, branch}, {pc + 16, op}}
		code, count := compiler.emit(blk, false)
		if count != len(blk) {
			t.Fatalf("fused %d of %d", count, len(blk))
		}
		entry := arena.Publish(code)
		for _, eax := range []uint64{0, 1, 2} {
			table := new(tlb)
			table.pages[0] = testTranslation(ptr, ptr)
			c := x86.CPU{RIP: pc - 3, RFLAGS: 0xad7}
			c.R[0], c.R[4], c.R[7] = eax, 128, 0x2345
			want, data := c, *mem
			n := 0
			for n < len(blk) && want.RIP == blk[n].pc && !(n == 2 && tc.fault) {
				if err := want.Execute(&blk[n].inst, &data); err != nil {
					t.Fatal(err)
				}
				n++
			}
			fault := tc.fault && want.RIP == pc+16
			if got := enter(entry, &c, table); got != n || c.RIP != want.RIP || c.R != want.R || c.RFLAGS != want.RFLAGS || *mem != data || (table.size == 8) != fault {
				t.Fatalf("%x eax=%d retired=%d/%d flags=%x/%x pc=%x/%x fault=%v", tc.branch, eax, got, n, c.RFLAGS, want.RFLAGS, c.RIP, want.RIP, fault)
			}
		}
	}
}
