package arm64

import (
	"math"
	"testing"
)

func TestSaturatingNarrow(t *testing.T) {
	var source [16]byte
	for i, x := range []int16{-32768, -129, -1, 0, 127, 255, 256, 32767} {
		le.PutUint16(source[2*i:], uint16(x))
	}
	for _, tc := range []struct {
		op   uint32
		want [8]byte
	}{
		{0x2e212800, [8]byte{0, 0, 0, 0, 127, 255, 255, 255}},       // SQXTUN
		{0x0e214800, [8]byte{128, 128, 255, 0, 127, 127, 127, 127}}, // SQXTN
		{0x2e214800, [8]byte{255, 255, 255, 0, 127, 255, 255, 255}}, // UQXTN
		{0x2f0d8c00, [8]byte{0, 0, 0, 0, 16, 32, 32, 255}},          // SQRSHRUN #3
		{0x0f0d9400, [8]byte{128, 239, 255, 0, 15, 31, 32, 127}},    // SQSHRN #3
		{0x2f0f9c00, [8]byte{255, 255, 255, 0, 64, 128, 128, 255}},  // UQRSHRN #1
	} {
		for _, high := range []bool{false, true} {
			c := CPU{FPSR: 1}
			c.V[0] = source
			var want [16]byte
			op := tc.op
			if high {
				op |= 1 << 30
				copy(want[:8], source[:8])
				copy(want[8:], tc.want[:])
			} else {
				copy(want[:], tc.want[:])
			}
			steps(t, &c, nil, op)
			if c.V[0] != want || c.FPSR != 1|1<<27 {
				t.Fatalf("op %08x: got %x, FPSR %x, want %x with QC", op, c.V[0], c.FPSR, want)
			}
		}
	}
	var c CPU
	c.V[0] = [16]byte{10, 2: 255, 3: 127}
	steps(t, &c, nil, 0x7f0e8c00) // SQRSHRUN B0, H0, #2
	if c.V[0] != [16]byte{3} || c.FPSR != 0 {
		t.Fatalf("scalar: %x, FPSR %x", c.V[0], c.FPSR)
	}
	le.PutUint64(c.V[0][:], math.MaxUint64)
	steps(t, &c, nil, 0x2ea14800) // UQXTN V0.2S, V0.2D
	if get(c.V[0][:8]) != math.MaxUint32 || c.FPSR != 1<<27 {
		t.Fatalf("unsigned: %x, FPSR %x", c.V[0], c.FPSR)
	}
}

func TestDoublingMultiplyHigh(t *testing.T) {
	for _, tc := range []struct {
		op   uint32
		want uint16
	}{
		{0x4f41c000, 1}, // SQDMULH by element
		{0x4f41d000, 2}, // SQRDMULH by element
		{0x6e61b400, 2}, // SQRDMULH vector
	} {
		var c CPU
		fill(&c.V[0], 16, 2, 3)
		fill(&c.V[1], 16, 2, 16384)
		steps(t, &c, nil, tc.op)
		if le.Uint16(c.V[0][14:]) != tc.want || c.FPSR != 0 {
			t.Fatalf("op %08x: %x, FPSR %x", tc.op, c.V[0], c.FPSR)
		}
	}
	var c CPU
	fill(&c.V[0], 16, 4, 1<<31)
	le.PutUint32(c.V[1][12:], 1<<31)
	steps(t, &c, nil, 0x5fa1d800) // SQRDMULH S0, S0, V1.S[3]
	if get(c.V[0][:8]) != math.MaxInt32 || c.FPSR != 1<<27 {
		t.Fatalf("signed overflow: %x, FPSR %x", c.V[0], c.FPSR)
	}
}

func TestVectorCompareZero(t *testing.T) {
	for _, tc := range []struct {
		op   uint32
		mask byte
	}{
		{0x4ea0c800, 4}, {0x6ea0c800, 6}, {0x4ea0d800, 2}, {0x6ea0d800, 3}, {0x4ea0e800, 1},
	} {
		var c CPU
		for i, x := range []float64{-1, math.Copysign(0, -1), 1, math.NaN()} {
			set(lane(&c.V[0], i*4, 4), fpBits(x, 4))
		}
		steps(t, &c, nil, tc.op)
		for i := range 4 {
			if le.Uint32(c.V[0][i*4:]) != uint32(selectMask(tc.mask&(1<<i) != 0)) {
				t.Fatalf("op %08x: %x", tc.op, c.V[0])
			}
		}
		if (c.FPSR&1 != 0) != (tc.op != 0x4ea0d800) {
			t.Fatalf("op %08x: FPSR %x", tc.op, c.FPSR)
		}
	}
}

func TestReciprocalRefinement(t *testing.T) {
	for _, tc := range []struct {
		estimate, step          uint32
		want, refined, zeroStep float64
	}{
		{0x4ea1d801, 0x4e20fc22, 0x1.55p-2, 2 - 3*0x1.55p-2, 2},         // FRECPE, FRECPS
		{0x6ea1d801, 0x4ea0fc22, 0x1.27p-1, (3 - 3*0x1.27p-1) / 2, 1.5}, // FRSQRTE, FRSQRTS
	} {
		var c CPU
		set(c.V[0][:4], fpBits(3, 4))
		steps(t, &c, nil, tc.estimate, tc.step)
		if get(c.V[1][:4]) != fpBits(tc.want, 4) || get(c.V[2][:4]) != fpBits(tc.refined, 4) ||
			get(c.V[2][4:8]) != fpBits(tc.zeroStep, 4) || c.FPSR != 2 {
			t.Fatalf("op %08x: %x %x, FPSR %x", tc.estimate, c.V[1], c.V[2], c.FPSR)
		}
	}
}

func TestScalarPairwiseAdd(t *testing.T) {
	for size, op := range map[int]uint32{4: 0x7e30d800, 8: 0x7e70d800} {
		var c CPU
		set(c.V[0][:size], fpBits(1.5, size))
		set(c.V[0][size:2*size], fpBits(-3, size))
		steps(t, &c, nil, op)
		if get(c.V[0][:8]) != fpBits(-1.5, size) || get(c.V[0][8:]) != 0 {
			t.Fatalf("op %08x: %x", op, c.V[0])
		}
	}
}
