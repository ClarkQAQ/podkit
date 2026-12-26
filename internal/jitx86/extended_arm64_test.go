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

func TestARM64Extended(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 81))
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	host := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := new(tlb)
	table.pages[0] = testTranslation(host, host)
	for _, src := range []string{
		"df2fdf6f08dbe9", "df2fdf6f08dff1", "d9eed9e8dbe9", "d9eed9eedbe9", "df2fd8c0", "d93f", "d92f", "df2fdf6f08d9c9ddd9", "dd07dc4f08", "df07", "db07", "df2f", "dd07", "d907", "db2f", "d9e8", "d9ee", "df2fdd5f10", "df2fdd5710", "db07df6f08dec9dd5f10", "df2fdf6f08dec9dd5f10", "dd07dd4708dec9dd5f10", "df2fdb7f10", "df2fd9c0ddd8",
	} {
		entry, blk := nativeBlock(t, &arena, src)
		for k := range 512 {
			c := x86.CPU{RIP: blk[0].pc, RFLAGS: 0x202 | rng.Uint64()&0xcd5, FCW: 0x37f, FSW: uint16(rng.Uint32()), FTW: uint8(rng.Uint32())}
			for j := range c.R {
				c.R[j] = rng.Uint64()
			}
			c.R[7] = 128
			a, b := rng.Uint64(), rng.Uint64()
			switch src {
			case "dd07dc4f08", "dd07", "dd07dd4708dec9dd5f10":
				a = math.Float64bits(math.Ldexp(float64(int64(a)), int(a&511)-300))
				b = math.Float64bits(math.Ldexp(float64(int64(b)), int(b&511)-300))
			case "d907":
				a = uint64(math.Float32bits(float32(int64(a))))
			default:
				if k == 0 && len(src) == 4 {
					a = 0
				}
				if k == 1 && blk[0].inst.MemBytes != 0 {
					a = 1 << (8*blk[0].inst.MemBytes - 1)
				}
			}
			binary.LittleEndian.PutUint64(mem[128:], a)
			binary.LittleEndian.PutUint64(mem[136:], b)
			want, wantMem := c, *mem
			for j := range blk {
				if err := want.Execute(&blk[j].inst, &wantMem); err != nil {
					t.Fatal(src, err)
				}
			}
			got := enter(entry, &c, table)
			if got != len(blk) || c.RIP != want.RIP || c.R != want.R || c.RFLAGS != want.RFLAGS || c.ST != want.ST || c.FCW != want.FCW || c.FSW != want.FSW || c.FTW != want.FTW || *mem != wantMem {
				t.Fatalf("%s round %d retired %d/%d input=%x,%x FSW=%x/%x FTW=%x/%x memory=%x/%x\n%x\n%x", src, k, got, len(blk), a, b, c.FSW, want.FSW, c.FTW, want.FTW, mem[144:154], wantMem[144:154], c.ST, want.ST)
			}
		}
	}
}

func TestARM64ExtendedRounding(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	table := new(tlb)
	table.pages[0] = testTranslation(0, uint64(uintptr(unsafe.Pointer(&mem[0]))))
	entry, blk := nativeBlock(t, &arena, "dd1f")
	for _, m := range []uint64{1<<63 | 1023, 1<<63 | 1024, 1<<63 | 1025, 1<<63 | 3072, math.MaxUint64} {
		for _, e := range []uint16{15361, 16383, 0xbfff, 17406} {
			c := x86.CPU{RIP: blk[0].pc, FCW: 0x37f, FTW: 1}
			binary.LittleEndian.PutUint64(c.ST[0][:], m)
			binary.LittleEndian.PutUint16(c.ST[0][8:], e)
			want := c
			var expected nativePage
			if err := want.Execute(&blk[0].inst, &expected); err != nil {
				t.Fatal(err)
			}
			if n := enter(entry, &c, table); n != 1 || *mem != expected || c.FSW != want.FSW || c.FTW != want.FTW {
				t.Fatalf("rounding %x/%x: got %x expected %x", m, e, mem[:8], expected[:8])
			}
		}
	}
}

func TestARM64ExtendedFallback(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))
	for _, v := range []struct {
		src        string
		cw, e      uint16
		addr, miss uint64
	}{
		{"dec9", 0x27f, 0x3fff, 0, 0}, {"dec9", 0x37f, 0x7fff, 0, 0}, {"dec9", 0x37f, 0, 0, 0},
		{"dd1f", 0x37f, 1, 0, 0}, {"dd1f", 0x37f, 0x7fff, 0, 0}, {"dd07", 0x37f, 0, 0, 0},
		{"df3f", 0x37f, 0x3fff, 0, 0}, {"df3f", 0xf7f, 0x403e, 0, 0}, {"df3f", 0xf7f, 0x3fff, 4094, 8}, {"dee9", 0xb7f, 0x3fff, 0, 0}, {"dee9", 0x37f, 0x7fff, 0, 0},
		{"db3f", 0x37f, 0x3fff, 4087, 10}, {"df2f", 0x37f, 0, 4094, 8},
	} {
		entry, blk := nativeBlock(t, &arena, v.src)
		c := x86.CPU{RIP: blk[0].pc, FCW: v.cw, FTW: 3, RFLAGS: 0x203}
		c.R[7] = v.addr
		for k := range 2 {
			c.ST[k][7] = 128
			binary.LittleEndian.PutUint16(c.ST[k][8:], v.e)
		}
		table := new(tlb)
		table.pages[0] = testTranslation(base, base)
		before := c
		if n := enter(entry, &c, table); n != 0 || before != c || *mem != (nativePage{}) || table.size != v.miss {
			t.Fatalf("%+v retired=%d changed=%v miss=%d", v, n, c != before, table.size)
		}
	}
}

func TestARM64ExtendedProductRounding(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	entry, blk := nativeBlock(t, &arena, "dec9")
	const unit = uint64(1) << 63
	for _, a := range []uint64{unit, unit + 1, unit + 3, unit + 5, unit + unit/2, math.MaxUint64} {
		for _, b := range []uint64{unit + unit/2 - 1, unit + unit/2, unit + unit/2 + 1, math.MaxUint64} {
			c := x86.CPU{RIP: blk[0].pc, FCW: 0x37f, FTW: 0x81, FSW: 7 << 11}
			binary.LittleEndian.PutUint64(c.ST[7][:], a)
			binary.LittleEndian.PutUint64(c.ST[0][:], b)
			binary.LittleEndian.PutUint16(c.ST[7][8:], 0x3fff)
			binary.LittleEndian.PutUint16(c.ST[0][8:], 0xbfff)
			want := c
			if err := want.Execute(&blk[0].inst, nil); err != nil {
				t.Fatal(err)
			}
			if n := enter(entry, &c, new(tlb)); n != 1 || c != want {
				t.Fatalf("product %x * %x retired=%d got %x expected %x", a, b, n, c.ST[0], want.ST[0])
			}
		}
	}
}

func TestARM64ExtendedConversionAndSubtract(t *testing.T) {
	var arena jit.Arena
	defer arena.Close()
	mem := new(nativePage)
	var pin runtime.Pinner
	pin.Pin(mem)
	defer pin.Unpin()
	host := uint64(uintptr(unsafe.Pointer(&mem[0])))
	table := new(tlb)
	table.pages[0] = testTranslation(host, host)
	rng := rand.New(rand.NewPCG(95, 19))
	for _, src := range []string{"df3f", "db1f", "df1f", "dd0f", "db17", "dee9", "d80f"} {
		entry, blk := nativeBlock(t, &arena, src)
		i := &blk[0].inst
		for k := range 384 {
			c := x86.CPU{RIP: blk[0].pc, FCW: 0xf7f, FSW: uint16(k%8) << 11, FTW: 255, RFLAGS: 0x2d3}
			c.R[7] = 128
			exponent := uint16(16383+k%(i.MemBytes*8+2)-4) | uint16((k>>1)&1)<<15
			if src == "dee9" || src == "dd0f" || src == "d80f" {
				c.FCW = 0x37f
			}
			if src == "dee9" {
				exponent = uint16(64+rng.Uint32()%(32767-64)) | uint16(k&1)<<15
			}
			m := rng.Uint64() | 1<<63
			for j := range 2 {
				reg := &c.ST[(k+j)&7]
				if src == "d80f" {
					m = 0
					exponent &= 0x8000
				}
				binary.LittleEndian.PutUint64(reg[:], m)
				binary.LittleEndian.PutUint16(reg[8:], exponent)
				if k%5 != 0 {
					m = rng.Uint64() | 1<<63
				}
			}
			binary.LittleEndian.PutUint64(mem[128:], uint64(math.Float32bits(float32(1-2*(k&1))))|0xdeadbeef00000000)
			want, data := c, *mem
			if err := want.Execute(i, &data); err != nil {
				t.Fatal(err)
			}
			if n := enter(entry, &c, table); n != 1 || c.RIP != want.RIP || c.R != want.R || c.RFLAGS != want.RFLAGS || c.ST != want.ST || c.FSW != want.FSW || c.FTW != want.FTW || *mem != data {
				t.Fatalf("%s k=%d retired=%d data=%x/%x ST=%x/%x", src, k, n, mem[128:136], data[128:136], c.ST, want.ST)
			}
		}
	}
}
