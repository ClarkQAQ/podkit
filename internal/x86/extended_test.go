package x86

import (
	"math"
	"math/big"
	"math/rand/v2"
	"testing"
)

func TestExtendedRounding(t *testing.T) {
	rng := rand.New(rand.NewPCG(22, 73))
	for i := range 4096 {
		n := int64(rng.Uint64())
		if i < 3 {
			n = []int64{0, 1, math.MinInt64}[i]
		}
		x := new(big.Float).SetPrec(64).SetInt64(n)
		a := extInteger(n)
		if a != packExt(x) {
			t.Fatalf("FILD %d", n)
		}
		y := new(big.Float).SetPrec(64).SetUint64(rng.Uint64())
		product, ok := multiplyExtended(a, packExt(y))
		want := new(big.Float).SetPrec(64).Mul(x, y)
		if !ok || product != packExt(want) {
			t.Fatalf("FMUL %v * %v", x, y)
		}
		f, _ := want.Float64()
		if math.Float64bits(extDouble(product)) != math.Float64bits(f) {
			t.Fatal("FSTP rounding")
		}
	}
}

func TestFastExtendedConversions(t *testing.T) {
	rng := rand.New(rand.NewPCG(443, 7))
	for i := range 4096 {
		f := math.Float64frombits(rng.Uint64())
		if i < 8 {
			f = []float64{0, math.Copysign(0, -1), math.SmallestNonzeroFloat64, -0.5, 1.5, 2.5, math.Inf(1), math.Inf(-1)}[i]
		}
		if !math.IsNaN(f) && extFloat(f) != packExt(big.NewFloat(f)) {
			t.Fatalf("conversion %g", f)
		}
		v := extFloat(math.Ldexp(float64(int64(rng.Uint64())), i%140-100))
		w := extFloat(math.Ldexp(float64(int64(rng.Uint64())), i%140-99))
		for _, sub := range []bool{false, true} {
			if got, ok := exactExtendedSum(v, w, sub); ok {
				a, b := extBig(v), extBig(w)
				if sub {
					a.Sub(a, b)
				} else {
					a.Add(a, b)
				}
				if got != packExt(a) {
					t.Fatal("sum", v, w, sub, got, packExt(a))
				}
			}
		}
		if compareExtended(v, w) != fpFlags(float64(extBig(v).Cmp(extBig(w))), 0) {
			t.Fatal("comparison", v, w)
		}
		if i < 8 {
			v = extFloat(f)
		}
		for mode := range uint16(4) {
			r := extBig(extRound(v, mode))
			z, acc := r.Int64()
			for _, n := range []int{16, 32, 64} {
				got, ok := extSigned(v, n, mode)
				valid := acc == big.Exact && signed(uint64(z), n) == z
				if ok != valid || ok && int64(got) != z || !ok && got != 1<<(n-1) {
					t.Fatalf("FIST %x mode=%d width=%d got=%x %t want=%x %t", v, mode, n, got, ok, z, valid)
				}
			}
		}
	}
}
