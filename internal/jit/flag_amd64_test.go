package jit

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
)

func TestDynamicFlagResults(t *testing.T) {
	e := newEngine(t)
	r := rand.New(rand.NewPCG(721, 119))
	m := &testMemory{}
	for flags := range uint32(16) {
		for cc := range uint32(16) {
			for _, size := range []uint32{0, 1 << 31} {
				c := arm64.CPU{NZCV: uint64(flags) << 28}
				for i := range c.X {
					c.X[i] = r.Uint64()
				}
				c.X[0] = 0x7fffffff
				c.X[1] = 0x80000000
				c.X[2] = 0x7fffffffffffffff
				c.X[3] = 0x8000000000000000
				c.X[4] = 0
				c.X[5] = 1
				c.X[6] = ^uint64(0)
				for _, op := range []uint32{0xd503201f, 0x2b000000, 0x6b000000, 0x6a000000, 0x31000400, 0x71000400, 0x3a000000, 0x7a000000, 0x7a400000, 0x3a400800} {
					n, k := r.Uint32N(8), r.Uint32N(8)
					if op != 0xd503201f {
						op |= size | n<<5
						if op&0x1f000000 != 0x11000000 {
							op |= k << 16
						}
						if op&0x3fe00000 == 0x3a400000 {
							op |= r.Uint32N(16)<<12 | flags
						} else {
							op |= r.Uint32N(32)
						}
					}
					for _, middle := range []uint32{0xd503201f, 0x9100040b, 0xaa0103ea, 0xd280000a, 0x8b0a004a, 0x14000001} {
						m.code = []uint32{op, middle, 0x9a81004d | cc<<12, 0x54000040 | cc, 0xd2800035, 0x9a05006b}
						compare(t, e, m, c)
					}
				}
			}
		}
	}
}

// The taken exit and the inlined successor need the same NZCV even when
// an intervening instruction kept host EFLAGS but changed RAX.
func TestFlagResultLifetime(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	for _, cmp := range []uint32{0x7100041f, 0xf100041f} { // CMP W0/X0, #1
		for _, x := range []uint64{0, 1, 2, 1 << 31, 1 << 63} {
			c := arm64.CPU{}
			c.X[0], c.X[1], c.X[2] = x, 3, 4
			for _, middle := range []uint32{
				0xd503201f, // NOP
				0x9100040b, // ADD X11, X0, #1
				0xaa0103ea, // MOV X10, X1
				0xd280000a, // MOV X10, #0
				0x9a81004d, // CSEL X13, X2, X1, EQ
				0x9a9f17ea, // CSET X10, EQ
			} {
				for cc := range uint32(16) {
					m.code = []uint32{cmp, middle, 0x54000040 | cc, 0xd2800027, 0x9a010046}
					compare(t, e, m, c)
				}
			}
		}
	}
}

func TestConditionalCompareResults(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	// Both widths, both arithmetic operations and both operand forms.
	for _, op := range []uint32{0x3a410000, 0x3a410800, 0x7a410000, 0x7a410800, 0xba410000, 0xba410800, 0xfa410000, 0xfa410800} {
		for literal := range uint32(16) {
			for _, z := range []uint64{0, 1} {
				c := arm64.CPU{NZCV: z << 30}
				c.X[0], c.X[1] = 0, 1
				for cc := range uint32(16) {
					// EQ selects arithmetic when Z is set. Otherwise import all four
					// bits of the NZCV literal, including the N=Z=1 cases.
					m.code = []uint32{op | literal, 0x54000040 | cc, 0xd2800027, 0x9a010046}
					compare(t, e, m, c)
				}
			}
		}
	}
}

func TestFloatingCompareResults(t *testing.T) {
	e := newEngine(t)
	m := new(testMemory)
	for _, op := range []uint32{0x1e212000, 0x1e612000, 0x1e202008, 0x1e602008} {
		for _, v := range []float64{-1, 0, 1, 2, math.NaN()} {
			var c arm64.CPU
			for i, x := range []float64{v, 1} {
				if op>>22&1 == 0 {
					binary.LittleEndian.PutUint32(c.V[i][:], math.Float32bits(float32(x)))
				} else {
					binary.LittleEndian.PutUint64(c.V[i][:], math.Float64bits(x))
				}
			}
			for _, signal := range []uint32{0, 16} {
				for cc := range uint32(16) {
					// Read FPSR into X8 to include FCMPE's invalid-operation bit.
					m.code = []uint32{op | signal, 0xd53b4428, 0x54000040 | cc, 0xd2800027, 0x9a010046}
					compare(t, e, m, c)
				}
			}
		}
	}
}
