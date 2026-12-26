package x86

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"

	x "golang.org/x/arch/x86/x86asm"
)

func TestCETDisabled(t *testing.T) {
	m := &testMemory{executable: 4096}
	start := CPU{RIP: 64, RFLAGS: 0xad7}
	for i := range start.R {
		start.R[i] = 0xfedcba9876543210 + uint64(i)
	}
	check := func(code ...byte) {
		t.Helper()
		copy(m.data[start.RIP:], code)
		i, err := DecodeInPage(m.FetchPage(0), start.RIP)
		if err != nil || i.Op != x.NOP || i.Len != len(code) {
			t.Fatalf("decode %x: %v len=%d err=%v", code, i, i.Len, err)
		}
		c, want := start, start
		want.RIP += uint64(len(code))
		if err := c.Step(m); err != nil || c != want {
			t.Fatalf("step %x: unexpected state %+v, err=%v", code, c, err)
		}
	}
	check(0xf3, 0x0f, 0x1e, 0xfa) // ENDBR64
	check(0xf3, 0x0f, 0x1e, 0xfb) // ENDBR32
	for reg := byte(0xc8); reg <= 0xcf; reg++ {
		check(0xf3, 0x0f, 0x1e, reg) // RDSSPD
		for _, rex := range []byte{0x41, 0x48, 0x49} {
			check(0xf3, rex, 0x0f, 0x1e, reg)
		}
	}
	// Neither memory operands nor adjacent opcode extensions are RDSSP.
	for _, modrm := range []byte{0x08, 0x48, 0x88, 0xc7, 0xd0} {
		if _, err := Decode([]byte{0xf3, 0x48, 0x0f, 0x1e, modrm}); err != ErrIllegal {
			t.Fatalf("unexpected RDSSP ModRM %x: %v", modrm, err)
		}
	}
}

func TestRDSSPPageBoundary(t *testing.T) {
	m := &testMemory{executable: 8192}
	const pc = 4092
	copy(m.data[pc:], []byte{0xf3, 0x48, 0x0f, 0x1e, 0xc8})
	if _, err := DecodeInPage(m.FetchPage(0), pc); err == nil {
		t.Fatal("speculative decode crossed the page boundary")
	}
	c := CPU{RIP: pc, R: [16]uint64{123}}
	if err := c.Step(m); err != nil || c.RIP != pc+5 || c.R[ax] != 123 {
		t.Fatalf("RDSSPQ: rip=%x rax=%x err=%v", c.RIP, c.R[ax], err)
	}
	c.RIP = pc
	m.executable = 4096
	if err := c.Step(m); err != ErrFault || c.RIP != pc || c.R[ax] != 123 {
		t.Fatalf("missing ModRM: rip=%x rax=%x err=%v", c.RIP, c.R[ax], err)
	}
}

func TestDecodeSharedEncoding(t *testing.T) {
	m := &testMemory{executable: 4096}
	at := func(pc uint64, code ...byte) *decoded {
		t.Helper()
		copy(m.data[pc:], code)
		got, err := decodeAt(m, pc)
		want, wantErr := Decode(code)
		if err != nil || wantErr != nil || got.inst != want {
			t.Fatalf("pc=%x code=%x: got %v %v, want %v %v", pc, code, got, err, want, wantErr)
		}
		return got
	}
	// Displace any previous entries for both addresses.
	for _, pc := range []uint64{64, 128} {
		at(pc, 0x90)
		at(pc, 0xc3)
	}
	mov := []byte{0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8}
	m.data[128+len(mov)] = 0xcc
	a := at(64, mov...)
	if b := at(128, mov...); a != b {
		t.Fatal("identical instructions at distinct PCs were decoded twice")
	}
	mov[9] ^= 0x80
	at(192, mov...)
	at(128, mov...)
	if !a.matches(m.data[64:]) {
		t.Fatal("replacing a cache entry modified a shared instruction")
	}
	copy(m.data[4090:], mov)
	if _, err := DecodeAt(m, 4090); err != ErrFault {
		t.Fatalf("incomplete instruction: %v", err)
	}
	m.executable = 8192
	at(4090, mov...)
	m.executable = 4096
	if _, err := DecodeAt(m, 4090); err != ErrFault {
		t.Fatalf("revoked second page: %v", err)
	}
}

func TestDecodeEncodingCollisions(t *testing.T) {
	for seed := range 4 {
		t.Run(string(rune('A'+seed)), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(42, uint64(seed)))
			m := &testMemory{executable: 4096}
			prefixes := [][]byte{
				{0x74}, {0xe8}, {0x0f, 0x85}, {0x48, 0x8d, 0x05}, {0x48, 0x89, 0x05},
				{0x48, 0x83, 0x3d}, {0x48, 0x83, 0xc0}, {0xf0, 0x48, 0x01}, {},
			}
			for i := range 2048 {
				pc := uint64(i % 32 * 16)
				src := m.data[pc : pc+15]
				binary.LittleEndian.PutUint64(src, r.Uint64())
				binary.LittleEndian.PutUint64(src[7:], r.Uint64())
				copy(src, prefixes[r.IntN(len(prefixes))])
				got, err := DecodeAt(m, pc)
				want, wantErr := Decode(src)
				if err != wantErr || got != want {
					t.Fatalf("pc=%x code=%x: got %v %v, want %v %v", pc, src, got, err, want, wantErr)
				}
			}
		})
	}
}

func TestFastInteger(t *testing.T) {
	r := rand.New(rand.NewPCG(30, 14))
	var raw [15]byte
	// Compare the complete x86asm metadata for all REX/opcode/ModRM
	// combinations, with randomized SIB, displacement and immediate bytes.
	for prefix := range 17 {
		off := 0
		if prefix != 0 {
			raw[0] = byte(0x40 + prefix - 1)
			off = 1
		}
		check := func(modRMOffset int) {
			for modrm := range 256 {
				raw[modRMOffset] = byte(modrm)
				binary.LittleEndian.PutUint64(raw[modRMOffset+1:], r.Uint64())
				binary.LittleEndian.PutUint64(raw[7:], r.Uint64())
				d := fastInteger(raw)
				if d == nil {
					continue
				}
				want, err := Decode(raw[:])
				if err != nil || d.inst != want || d.raw != raw {
					t.Fatalf("%x: got %#v, want %#v %v", raw, d.inst, want, err)
				}
			}
		}
		for op := range 256 {
			raw[off] = byte(op)
			check(off + 1)
		}
		raw[off] = 0x0f
		for _, op := range []byte{0xb6, 0xb7, 0xbe, 0xbf} {
			raw[off+1] = op
			check(off + 2)
		}
	}
}

func TestFastIntegerSIB(t *testing.T) {
	// Exercise absent bases, absent indexes, REX.B and REX.X for every scale.
	raw := [15]byte{0x48, 0x8b, 4, 0, 0x80, 0xff, 0xff, 0xff}
	for rex := byte(0x48); rex <= 0x4f; rex++ {
		raw[0] = rex
		for _, modrm := range []byte{4, 0x44, 0x84} {
			raw[2] = modrm
			for sib := range 256 {
				raw[3] = byte(sib)
				d := fastInteger(raw)
				want, err := Decode(raw[:])
				if d == nil || err != nil || d.inst != want {
					t.Fatalf("%x: got %#v, want %#v %v", raw, d, want, err)
				}
			}
		}
	}
}

func TestFastIntegerFallback(t *testing.T) {
	for _, raw := range [][15]byte{
		{0x66, 0x89, 0xd0},       // operand-size override
		{0x67, 0x8b, 0x00},       // address-size override
		{0x64, 0x48, 0x8b, 0x00}, // FS segment
		{0xf0, 0x01, 0x10},       // LOCK
		{0x40, 0x48, 0x89, 0xd0}, // multiple REX
		{0x48, 0x8d, 0xc1},       // LEA with register operand
		{0xc7, 0xf8},             // XBEGIN
	} {
		if d := fastInteger(raw); d != nil {
			t.Fatalf("%x: expected full decoder, got %v", raw, d.inst)
		}
	}
}

func TestDecodeCrossPageRewrite(t *testing.T) {
	m := &testMemory{executable: 8192}
	const pc = 4094
	copy(m.data[pc:], []byte{0x48, 0x8b, 0x85, 1, 2, 3, 4})
	check := func(n int) {
		t.Helper()
		got, err := DecodeAt(m, pc)
		want, wantErr := Decode(m.data[pc : pc+n])
		if err != nil || wantErr != nil || got != want || got.Len != n {
			t.Fatalf("n=%d: got %v %v, want %v %v", n, got, err, want, wantErr)
		}
	}
	check(7)
	// A changed ModRM on page two removes the displacement. No access
	// past that byte is allowed, even though the old instruction was longer.
	m.executable = 4097
	m.data[4096] = 0xc1
	check(3)
	m.data[4096] = 0x85
	if _, err := DecodeAt(m, pc); err != ErrFault {
		t.Fatalf("inaccessible displacement: %v", err)
	}
	m.executable = 4096
	m.data[4095] = 0x90
	check(2)
}

func TestDecodedMatches(t *testing.T) {
	d := decoded{raw: [15]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}}
	for n := 1; n <= len(d.raw); n++ {
		d.inst.Len = n
		if !d.matches(d.raw[:n]) || d.matches(d.raw[:n-1]) {
			t.Fatalf("invalid length check for %d bytes", n)
		}
		for i := range d.raw {
			src := d.raw
			src[i] ^= 0x80
			if d.matches(src[:]) != (i >= n) {
				t.Fatalf("length %d changed offset %d", n, i)
			}
		}
	}
}
