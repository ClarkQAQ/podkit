package jitx86

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"runtime"
	"testing"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestAMD64NativeDifferential(t *testing.T) {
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
		"4883f880", "664181f81234", "80fc01", "48813f11223344", "48f70734120000", "f6c401", "6681d07777", "4881d8ffffffff", "4080d7fd", "48ffc04839d8", "48ffc04885c0", "48ffc04883f806", "4981e1ffffffff", "4801c0", "4831c0",
		"ab", "a4", "a5", "48a5", "f3ab", "f348ab", "f3a5", "f348a5", "f366ab",
		"4801d8", "01d8", "6601d8", "00dc", "4883c0fe", "4829d8", "4819d8", "4811d8", "48ffcb", "fecc", "48f7d8", "48f7d0", "4839c37f12", "4839d80f9407", "480f4ec3", "410f9fc0",
		"0fb6c4", "0fbec4", "480fbec4", "4863c0", "41b9ffffffff", "48c7c1ffffffff", "498d4488ff", "488d05d4ffffff", "4889d84989c04989c1",
		"488b07", "488907", "8b07", "8a27", "66418b00", "4883470801", "488b5cce08", "64488b042528000000", "488b074883c001488907", "ff20",
		"0fc8", "480fcb", "4898", "6698", "98", "4899", "6699", "99", "48f7e1", "48f7e9", "f7e1", "f7e9", "480fafc1", "486bc103", "666bc103", "480fbcc1", "0fbdc1", "480faf07",
		"660f6fc1", "660f6f07", "660f7f07", "f30f6f4701", "0f114701", "f20f10c1", "f20f1107", "f30f10c1", "f30f1007", "660f6ec0", "66480f6ec0", "66480f7ec0", "660fd7c0",
		"660ffec1", "660f74c1", "660fefc1", "660f73f803", "660f72e006", "660f70c11b", "0fc6c11b", "660f6cc1", "4839c3480f46c1", "4839c3488b07480f46c1", "4889470448ff4704",
		"50", "5b", "c9", "54", "5c", "6aff", "c3", "e812345678", "e901000000", "ffd0",
		"4809d8", "4821d8", "4831d8", "4885d8", "48c1e001", "48d1e8", "48d1f8", "48d1c0", "48d1c8", "48d1d0", "48d1d8", "48d3e0",
	} {
		entry, blk := nativeBlock(t, &arena, src)
		for round := range 64 {
			cpu := x86.CPU{RIP: blk[0].pc, RFLAGS: (rng.Uint64() & 0xcd5) | 0x202, FS: 120}
			for j := range cpu.R {
				cpu.R[j] = rng.Uint64()
			}
			cpu.R[4], cpu.R[6], cpu.R[7], cpu.R[8] = 128, 24, 64, 32
			cpu.R[1] = uint64(round)
			cpu.R[5] = 96
			for j := range 2 {
				for k := range 16 {
					cpu.XMM[j][k] = byte(rng.Uint32())
				}
			}
			if src == "ff20" {
				cpu.R[0] = 128
			}
			for j := 0; j < 600; j++ {
				mem[j] = byte(rng.Uint32())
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
			case "48f70734120000", "f6c401", "48ffc04885c0", "4981e1ffffffff", "4831c0", "4809d8", "4821d8", "4831d8", "4885d8", "48c1e001", "48d1e8", "48d1f8", "48d3e0":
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

func TestAMD64NativeFaultBoundary(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, v := range []struct {
		src         string
		size, write uint64
	}{{"48ffcb488907", 8, 1}, {"48ffcb8b07", 4, 0}, {"48ffcb50", 8, 1}, {"48ffcbc3", 8, 0}} {
		entry, blk := nativeBlock(t, &arena, v.src)
		for _, addr := range []uint64{0, 0x1235000, 4095, ^uint64(0)} {
			var table tlb
			cpu := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x203}
			cpu.R[7], cpu.R[4] = addr, addr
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

func TestAMD64NativeMemoryPermissions(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	m := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(m)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(&m[0])))
	for _, v := range []struct {
		src                                    string
		read, write, addr, wantSize, wantWrite uint64
	}{
		{"488b07", 0, ptr, 0, 8, 0},
		{"488907", ptr, 0, 0, 8, 1},
		{"48ff07", 0, ptr, 0, 8, 0},
		{"488907", ptr, ptr, 4092, 8, 1},
		{"0f2907", ptr, ptr, 1, 0, 0},
	} {
		entry, block := nativeBlock(t, &arena, v.src)
		c := x86.CPU{RIP: block[0].pc, RFLAGS: 0x203}
		c.R[0], c.R[7] = 12345, v.addr
		c.XMM[0][0] = 123
		before := c
		var table tlb
		table.pages[0] = testTranslation(v.read, v.write)
		if n := enter(entry, &c, &table); n != 0 || c != before || *m != (nativePage{}) || table.size != v.wantSize || table.write != v.wantWrite {
			t.Fatalf("%s retirement=%d request=%#x,%d,%d state changed=%v", v.src, n, table.addr, table.size, table.write, c != before)
		}
	}
}

func TestAMD64NativeChainBudgetAndInvalidation(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	entry, insns := nativeBlock(t, &arena, "48ffc0ebfb") // inc rax; jmp -5
	pc := insns[0].pc
	table := tlb{budget: 255, identity: 11, fast: new([32768]fastEntry)}
	slot := &table.fast[(pc^pc>>15)&32767]
	*slot = fastEntry{pc: pc, identity: table.identity, entry: entry, count: 2}
	c := x86.CPU{RIP: pc, RFLAGS: 0x203}
	if n := enter(entry, &c, &table); n != 254 || table.blocks != 127 || c.RIP != pc || c.R[0] != 127 || c.RFLAGS&x86.CF == 0 {
		t.Fatalf("budget=%d retired=%d blocks=%d pc=%x ax=%x flags=%x", table.budget, n, table.blocks, c.RIP, c.R[0], c.RFLAGS)
	}
	table.identity++
	if n := enter(entry, &c, &table); n != 2 || table.blocks != 1 || c.RIP != pc || c.R[0] != 128 {
		t.Fatalf("stale chain retired=%d blocks=%d pc=%x ax=%x", n, table.blocks, c.RIP, c.R[0])
	}
}

func TestAMD64Extended(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	rng := rand.New(rand.NewPCG(79, 1))
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := new(tlb)
	table.pages[0] = testTranslation(base, base)
	for _, src := range []string{
		"db07", "df07", "df2f", "dd07", "db2f", "d9e8", "d9ee", "df2fdd5f10", "db07df6f08dec9dd5f10", "df2fdf6f08dec9dd5f10", "dd07dd4708dec9dd5f10", "df2fdb7f10", "df2fd9c0ddd8",
		"0f1607", "0f1707", "660f1607", "660f1707", "660f2fc1", "660f2ec1", "0f2fc1", "0f2ec1", "660f2f07", "4887d8", "4194", "480fa3d8", "0fba67040a", "48f7f1", "ff17", "ff37",
	} {
		entry, blk := nativeBlock(t, &arena, src)
		for k := range 512 {
			c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x202 | rng.Uint64()&0xcd5, FCW: 0x37f, FSW: uint16(rng.Uint32()), FTW: uint8(rng.Uint32())}
			for j := range c.R {
				c.R[j] = rng.Uint64()
			}
			c.R[7], c.R[4], c.R[2], c.R[1] = 32, 128, 1, 2+rng.Uint64()>>1
			a, b := rng.Uint64(), rng.Uint64()
			if src == "dd07" || src == "dd07dd4708dec9dd5f10" {
				a = math.Float64bits(math.Ldexp(float64(int64(a)), int(a&511)-300))
				b = math.Float64bits(math.Ldexp(float64(int64(b)), int(b&511)-300))
			} else if k == 0 && len(src) <= 4 {
				a, b = 0, 0
			}
			binary.LittleEndian.PutUint64(mem[32:], a)
			binary.LittleEndian.PutUint64(mem[40:], b)
			binary.LittleEndian.PutUint64(c.XMM[0][:], b)
			binary.LittleEndian.PutUint64(c.XMM[1][:], a)
			before, want, wantMem := c, c, *mem
			for j := range blk {
				if err := want.Execute(&blk[j].inst, &wantMem); err != nil {
					t.Fatal(src, err)
				}
			}
			n := enter(entry, &c, table)
			if n != len(blk) || c.RIP != want.RIP || c.R != want.R || c.RFLAGS != want.RFLAGS || c.XMM != want.XMM || c.ST != want.ST || c.FSW != want.FSW || c.FTW != want.FTW || *mem != wantMem {
				if n == 0 && c == before && *mem == wantMem {
					unordered := math.IsNaN(math.Float64frombits(a)) || math.IsNaN(math.Float64frombits(b))
					if src == "0f2fc1" || src == "0f2ec1" {
						unordered = math.IsNaN(float64(math.Float32frombits(uint32(a)))) || math.IsNaN(float64(math.Float32frombits(uint32(b))))
					}
					if unordered && (src == "660f2fc1" || src == "660f2ec1" || src == "0f2fc1" || src == "0f2ec1" || src == "660f2f07") {
						continue
					}
				}
				t.Fatalf("%s round %d done=%d/%d input=%x,%x cpu=%t, flags=%x/%x, FSW=%x/%x, FTW=%x/%x, mem=%x/%x\n%x\n%x", src, k, n, len(blk), a, b, c.R == want.R, c.RFLAGS, want.RFLAGS, c.FSW, want.FSW, c.FTW, want.FTW, mem[48:56], wantMem[48:56], c.ST, want.ST)
			}
		}
	}
}

func TestAMD64LocalBackedge(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	entry, insns := nativeBlock(t, &arena, "48ffc975fb") // dec rcx; jnz -5
	pc := insns[0].pc
	table := tlb{budget: 101, fast: new([32768]fastEntry)}
	c := x86.CPU{RIP: pc, RFLAGS: 0x203}
	c.R[1] = 53
	if n := enter(entry, &c, &table); n != 100 || table.blocks != 50 || c.RIP != pc || c.R[1] != 3 || c.RFLAGS&x86.CF == 0 {
		t.Fatalf("partial loop retired=%d blocks=%d pc=%x cx=%d flags=%x", n, table.blocks, c.RIP, c.R[1], c.RFLAGS)
	}
	if n := enter(entry, &c, &table); n != 6 || table.blocks != 3 || c.RIP != pc+5 || c.R[1] != 0 || c.RFLAGS&(x86.CF|x86.ZF) != x86.CF|x86.ZF {
		t.Fatalf("completed loop retired=%d blocks=%d pc=%x cx=%d flags=%x", n, table.blocks, c.RIP, c.R[1], c.RFLAGS)
	}
}

func TestAMD64GuardedFallback(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, src := range []string{"48f7f1", "48f7f3", "660f2fc1", "dec9", "df2fdd5f10"} {
		entry, insns := nativeBlock(t, &arena, src)
		c := x86.CPU{RIP: insns[0].pc, RFLAGS: 0xa53, FCW: 0x27f}
		c.R[2], c.R[3] = 1, 1 // DIV RCX divides by zero, DIV RBX overflows.
		binary.LittleEndian.PutUint64(c.XMM[1][:], math.Float64bits(math.NaN()))
		var table tlb
		want := c
		if n := enter(entry, &c, &table); n != 0 || c != want {
			t.Fatalf("%s retired=%d state changed=%v", src, n, c != want)
		}
	}
}

func TestAMD64BranchFallthrough(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	for _, src := range []string{
		"83f801740583c303",     // cmp eax,1; je exit; add ebx,3
		"83c00170f883eb03",     // add eax,1; jo before; sub ebx,3
		"83f801740583f8027503", // consecutive comparisons
		"83f80174050f94c3",     // SETE consumes the comparison flags
	} {
		entry, block := nativeBlock(t, &arena, src)
		for _, value := range []uint64{0, 1, 2, 0x7fffffff, 0xffffffff} {
			cpu := x86.CPU{RIP: block[0].pc, RFLAGS: 0xad7}
			cpu.R[0] = value
			want := cpu
			n := 0
			for n < len(block) && want.RIP == block[n].pc {
				if err := want.Execute(&block[n].inst, nil); err != nil {
					t.Fatal(err)
				}
				n++
			}
			var table tlb
			if got := enter(entry, &cpu, &table); got != n || cpu != want {
				t.Fatalf("%s input %#x retired %d/%d flags %#x/%#x pc %#x/%#x", src, value, got, n, cpu.RFLAGS, want.RFLAGS, cpu.RIP, want.RIP)
			}
		}
	}
	// A TLB miss after a non-taken branch must retain the original flags.
	entry, block := nativeBlock(t, &arena, "83f80174058b07")
	var table tlb
	cpu := x86.CPU{RIP: block[0].pc, RFLAGS: 0x202}
	want := cpu
	for i := range 2 {
		if err := want.Execute(&block[i].inst, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := enter(entry, &cpu, &table); n != 2 || cpu != want || table.size != 4 {
		t.Fatal("fault after fallthrough", n, table.size, cpu.RFLAGS, want.RFLAGS)
	}
}

func TestAMD64NativeX87Differential(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	rng := rand.New(rand.NewPCG(931, 5))
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := new(tlb)
	table.pages[0] = testTranslation(base, base)
	for _, src := range []string{
		"d9c9", "d9cf", "ddd1", "ddd9", "dddf", // FXCH, FST, FSTP
		"d8c0", "dee9", "dbe9", "dbf1", "dfe9", "dff1", // FADD, FSUBP, F(U)COMI(P)
		"d92f", "d93f", "df3f", "dd0f", // FLDCW, FNSTCW, FISTP, FISTTP
	} {
		entry, block := nativeBlock(t, &arena, src)
		for k := range 128 {
			c := x86.CPU{RIP: block[0].pc, RFLAGS: 0x202 | rng.Uint64()&0xcd5, FCW: 0x37f, FSW: uint16(rng.Uint32()), FTW: uint8(rng.Uint32())}
			c.R[7] = 16
			if src == "df3f" {
				c.FCW = 0xf7f
			}
			for j := range c.ST {
				binary.LittleEndian.PutUint64(c.ST[j][:], rng.Uint64()|1<<63)
				binary.LittleEndian.PutUint16(c.ST[j][8:], uint16(16383+k%63)|uint16(k%2)<<15)
			}
			top := int(c.FSW>>11) & 7
			switch src {
			case "dee9":
				c.ST[(top+1)&7] = c.ST[top]
			case "dbe9", "dbf1", "dfe9", "dff1":
				c.ST[(top+1)&7] = [10]byte{9: byte((k & 1) << 7)}
				if k%3 == 0 {
					c.ST[top] = [10]byte{9: byte((k & 1) << 7)}
				}
			}
			binary.LittleEndian.PutUint64(mem[16:], rng.Uint64())
			want, wantMem := c, *mem
			if err := want.Execute(&block[0].inst, &wantMem); err != nil {
				t.Fatal(err)
			}
			n := enter(entry, &c, table)
			if n != 1 || c.RIP != want.RIP || c.R != want.R || c.RFLAGS != want.RFLAGS || c.FCW != want.FCW || c.FSW != want.FSW || c.FTW != want.FTW || c.ST != want.ST || *mem != wantMem {
				t.Fatalf("%s %s k=%d n=%d stack=%t tags=%x/%x status=%x/%x flags=%x/%x data=%x/%x", src, block[0].inst.String(), k, n, c.ST == want.ST, c.FTW, want.FTW, c.FSW, want.FSW, c.RFLAGS, want.RFLAGS, mem[16:24], wantMem[16:24])
			}
		}
	}
}

func TestAMD64X87FallbackPreservesState(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	ptr := uint64(uintptr(unsafe.Pointer(&mem[0])))
	var table tlb
	table.pages[0] = testTranslation(ptr, ptr)
	for _, tc := range []struct {
		src     string
		cw, exp uint16
	}{
		{"d8c0", 0x27f, 16383}, {"d8c0", 0x37f, 32766},
		{"dee9", 0x37f, 16383}, {"dbe9", 0x37f, 32767},
		{"df3f", 0x37f, 16383}, {"df3f", 0xf7f, 16446}, {"dd0f", 0x37f, 16382},
	} {
		entry, block := nativeBlock(t, &arena, tc.src)
		c := x86.CPU{RIP: block[0].pc, RFLAGS: 0xad7, FCW: tc.cw, FTW: 3}
		binary.LittleEndian.PutUint64(c.ST[0][:], 1<<63)
		binary.LittleEndian.PutUint16(c.ST[0][8:], tc.exp)
		before := c
		if n := enter(entry, &c, &table); n != 0 || before != c || *mem != (nativePage{}) {
			t.Fatalf("guard %s retired %d", tc.src, n)
		}
	}
}
