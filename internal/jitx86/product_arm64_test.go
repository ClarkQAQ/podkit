package jitx86

import (
	"encoding/binary"
	"math/rand/v2"
	"runtime"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/x86"
	x "golang.org/x/arch/x86/x86asm"
)

func TestARM64ProductDifferential(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	table := new(tlb)
	table.pages[0] = testTranslation(uint64(uintptr(unsafe.Pointer(mem))), 0)
	rng := rand.New(rand.NewPCG(311, 8))
	edges := []uint64{0, 1, 2, 1 << 31, 1<<32 - 1, 1 << 32, 1 << 63, ^uint64(0)}
	for _, src := range []string{
		"f7e3", "48f7e3", "f7e0", "48f7e0", "f7e2", "48f7e2", "49f7e0",
		"f727", "48f727", "48f7e3720a", "f7e331c9",
		"f7f3", "48f7f3", "f7f0", "48f7f0", "49f7f0", "f737", "48f737",
		"660fbcc3", "0fbcc3", "480fbcc3", "4d0fbcc0", "0fbc07", "480fbc07",
		"480fbcc3740a", "0fbcc331c9", "4898",
	} {
		entry, block := nativeBlock(t, &arena, src)
		inst := &block[0].inst
		for round := range 128 {
			c := x86.CPU{RIP: block[0].pc, RFLAGS: 0x202 | rng.Uint64()&0xcd5}
			for k := range c.R {
				c.R[k] = rng.Uint64()
			}
			operand := rng.Uint64()
			if round < len(edges)*len(edges) {
				c.R[0], operand = edges[round/len(edges)], edges[round%len(edges)]
			}
			if inst.Op == x.DIV {
				if operand == 0 || inst.DataSize == 32 && uint32(operand) == 0 {
					operand++
				}
				if inst.Args[0] == x.EAX || inst.Args[0] == x.RAX {
					c.R[0] = operand
				}
				c.R[2] = 0
				if inst.DataSize == 32 {
					d := uint32(operand)
					hi := rng.Uint32() % d
					if round%2 == 0 {
						hi = d - 1
					}
					c.R[2] = rng.Uint64()&0xffffffff00000000 | uint64(hi)
				}
			}
			c.R[3], c.R[7], c.R[8] = operand, 71, operand
			binary.LittleEndian.PutUint64(mem[71:], operand)
			want := c
			for j := range block {
				if err := want.Execute(&block[j].inst, mem); err != nil {
					t.Fatal(src, round, err)
				}
			}
			if n := enter(entry, &c, table); n != len(block) || c.R != want.R || c.RIP != want.RIP || c.RFLAGS != want.RFLAGS || table.size != 0 {
				t.Fatalf("%s round=%d done=%d operand=%x\ngot  rip=%x reg=%x flags=%x\nwant rip=%x reg=%x flags=%x", src, round, n, operand, c.RIP, c.R, c.RFLAGS, want.RIP, want.R, want.RFLAGS)
			}
		}
	}
}

func TestARM64DivideFallback(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, tc := range []struct {
		div   string
		hi, d uint64
		err   error
	}{
		{"f7f3", 0, 1 << 32, x86.ErrDivide},
		{"f7f3", 1<<32 | 19, 19, x86.ErrDivide},
		{"f7f3", 20, 19, x86.ErrDivide},
		{"48f7f3", 0, 0, x86.ErrDivide},
		{"48f7f3", 19, 19, x86.ErrDivide},
		{"48f7f3", 20, 19, x86.ErrDivide},
		{"48f7f3", 18, 19, nil},
		{"48f7f2", 3, 1, x86.ErrDivide},
	} {
		for _, prefix := range []string{"", "48ffc1"} {
			entry, block := nativeBlock(t, &arena, prefix+tc.div+"31c9")
			var table tlb
			c := x86.CPU{RIP: block[0].pc, RFLAGS: 0xad7}
			c.R[0], c.R[2], c.R[3] = ^uint64(0), tc.hi, tc.d
			want := c
			idx := len(block) - 2
			if idx != 0 {
				if err := want.Execute(&block[0].inst, nil); err != nil {
					t.Fatal(err)
				}
			}
			if n := enter(entry, &c, &table); n != idx || c != want || table.size != 0 {
				t.Fatalf("%+v prefix=%s retired=%d rip=%x flags=%x regs=%x", tc, prefix, n, c.RIP, c.RFLAGS, c.R)
			}
			if err := c.Execute(&block[idx].inst, nil); err != tc.err {
				t.Fatalf("%+v fallback returned %v", tc, err)
			}
		}
	}
}

func TestARM64ProductReadMiss(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, src := range []string{"48f727", "48f737", "480fbc07"} {
		entry, block := nativeBlock(t, &arena, "48ffc1"+src)
		c := x86.CPU{RIP: block[0].pc, RFLAGS: 0xad7}
		c.R[0], c.R[2], c.R[7] = 99, 3, 4094
		want := c
		if err := want.Execute(&block[0].inst, nil); err != nil {
			t.Fatal(err)
		}
		var table tlb
		if n := enter(entry, &c, &table); n != 1 || c != want || table.addr != 4094 || table.size != 8 || table.write != 0 {
			t.Fatalf("%s retired=%d rip=%x read=%x,%d,%d", src, n, c.RIP, table.addr, table.size, table.write)
		}
	}
}
