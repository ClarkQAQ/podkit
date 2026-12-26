package x86

import (
	"encoding/hex"
	"math"
	"math/big"
	"math/bits"
	"math/rand/v2"
	"testing"
)

type testMemory struct {
	data       [8192]byte
	limit      uint64
	executable uint64
	atomic     int
}

func (m *testMemory) Read(addr uint64, dst []byte) bool {
	if addr > m.limit || uint64(len(dst)) > m.limit-addr {
		return false
	}
	copy(dst, m.data[addr:])
	return true
}
func (m *testMemory) Write(addr uint64, src []byte) bool {
	if addr > m.limit || uint64(len(src)) > m.limit-addr {
		return false
	}
	copy(m.data[addr:], src)
	return true
}
func (m *testMemory) WriteAtomic(addr uint64, src []byte) bool {
	m.atomic++
	return m.Write(addr, src)
}
func (m *testMemory) FetchByte(addr uint64) (byte, bool) {
	if addr >= m.executable {
		return 0, false
	}
	return m.data[addr], true
}
func (m *testMemory) FetchPage(addr uint64) *[4096]byte {
	if addr&4095 != 0 || addr >= m.executable || m.executable-addr < 4096 {
		return nil
	}
	return (*[4096]byte)(m.data[addr:])
}

func execute(t *testing.T, c *CPU, m Memory, src ...string) {
	t.Helper()
	for _, code := range src {
		raw, err := hex.DecodeString(code)
		if err != nil {
			t.Fatal(err)
		}
		i, err := Decode(raw)
		if err != nil || i.Len != len(raw) {
			t.Fatalf("%s: %v %v", code, i, err)
		}
		if err := c.Execute(&i, m); err != nil {
			t.Fatalf("%s: %v %v", code, i, err)
		}
	}
}

func TestDecodeBoundaryAndSelfModification(t *testing.T) {
	m := &testMemory{executable: 4096}
	c := CPU{RIP: 4095}
	m.data[4095] = 0x90
	if err := c.Step(m); err != nil || c.RIP != 4096 {
		t.Fatal(c.RIP, err)
	}
	c.RIP = 4095
	copy(m.data[4095:], []byte{0x48, 0x83, 0xc0, 1})
	if err := c.Step(m); err != ErrFault || c.RIP != 4095 {
		t.Fatal(c.RIP, err)
	}
	m.executable = 8192
	if err := c.Step(m); err != nil || c.R[0] != 1 || c.RIP != 4099 {
		t.Fatal(c, err)
	}
	c.RIP = 4095
	m.data[4098] = 2
	if err := c.Step(m); err != nil || c.R[0] != 3 {
		t.Fatal(c, err)
	}
	m.executable = 4096
	c.RIP = 4095
	if err := c.Step(m); err != ErrFault || c.R[0] != 3 {
		t.Fatal(c, err)
	}
	c.RIP = 0
	copy(m.data[:], []byte{0x48, 0x89, 0xd8})
	c.R[3] = 0x100000000
	if err := c.Step(m); err != nil || c.R[0] != c.R[3] {
		t.Fatal(c, err)
	}
	c.RIP = 1
	if err := c.Step(m); err != nil || c.R[0] != 0 {
		t.Fatal(c, err)
	}
}

func TestFaultBoundaryAndRestart(t *testing.T) {
	m := &testMemory{executable: 4096, limit: 4096}
	c := CPU{RFLAGS: 0x202}
	c.R[7] = 4094
	copy(m.data[:], []byte{0x48, 0x89, 0x07})
	c.R[0] = 12345
	if err := c.Step(m); err != ErrFault || c.RIP != 0 || m.data[4094] != 0 || m.atomic != 1 {
		t.Fatal(c, m.atomic, err)
	}
	copy(m.data[:], []byte{0xf3, 0xa4})
	m.data[128], m.data[129], m.data[130] = 10, 20, 30
	c.R[6], c.R[1] = 128, 3
	for range 2 {
		if err := c.Step(m); err != nil || c.RIP != 0 {
			t.Fatal(c, err)
		}
	}
	if err := c.Step(m); err != ErrFault || c.RIP != 0 || c.R[6] != 130 || c.R[7] != 4096 || c.R[1] != 1 || m.data[4095] != 20 {
		t.Fatal(c, err)
	}
	m.limit = 8192
	if err := c.Step(m); err != nil || c.RIP != 2 || m.data[4096] != 30 || c.R[1] != 0 {
		t.Fatal(c, err)
	}
	c.RIP = 0
	c.R[6], c.R[7] = ^uint64(0), ^uint64(0)
	if err := c.Step(m); err != nil || c.RIP != 2 {
		t.Fatal(c, err)
	}
}

func TestRegisterWidthsAndTLS(t *testing.T) {
	c := CPU{FS: 256, GS: 512}
	m := &testMemory{limit: 8192}
	c.R[0] = 0xfedcba9876543210
	execute(t, &c, m, "b47f", "40b480")
	if c.R[0] != 0xfedcba9876547f10 || c.R[4] != 128 {
		t.Fatal(c.R)
	}
	execute(t, &c, m, "0fb6c4")
	if c.R[0] != 127 {
		t.Fatal(c.R)
	}
	c.R[1] = 0xffffffff00000002
	execute(t, &c, m, "6467488901", "65488b0425a0000000", "64488b042502000000")
	if c.R[0] != 127 || m.data[258] != 127 {
		t.Fatal(c.R)
	}
	c.RIP = 0x7f000578c0
	execute(t, &c, m, "488d0505000000")
	if c.R[0] != 0x7f000578cc {
		t.Fatalf("rip-relative address %#x", c.R[0])
	}
}

func TestTraps(t *testing.T) {
	m := &testMemory{executable: 4096}
	for code, want := range map[string]error{"cc": ErrBreakpoint, "0f0b": ErrIllegal, "f04801d8": ErrIllegal, "48f7f1": ErrDivide, "0f05": ErrSyscall} {
		c := CPU{RFLAGS: 0x246}
		raw, _ := hex.DecodeString(code)
		copy(m.data[:], raw)
		if err := c.Step(m); err != want {
			t.Fatalf("%s: %v want %v", code, err, want)
		}
		if want == ErrSyscall {
			if c.RIP != 2 || c.R[1] != 2 || c.R[11] != 0x246 {
				t.Fatal(c)
			}
		} else if c.RIP != 0 {
			t.Fatal(c)
		}
	}
}

func TestArithmeticDifferential(t *testing.T) {
	r := rand.New(rand.NewPCG(23, 41))
	for _, prefix := range []string{"", "66", "48", "b"} {
		n := map[string]int{"": 32, "66": 16, "48": 64, "b": 8}[prefix]
		for _, op := range []byte{0x01, 0x29, 0x11, 0x19} {
			raw, _ := hex.DecodeString(prefix)
			if n == 8 {
				raw = nil
				op--
			}
			i, err := Decode(append(raw, op, 0xd8))
			if err != nil {
				t.Fatal(err)
			}
			for range 2000 {
				c := CPU{RFLAGS: 0x202 | r.Uint64()&CF}
				c.R[0], c.R[3] = r.Uint64(), r.Uint64()
				a, b := c.R[0]&mask(n), c.R[3]&mask(n)
				var carry uint64
				if op&0x30 == 0x10 {
					carry = c.RFLAGS & CF
				}
				sub := op&8 != 0
				u := new(big.Int).SetUint64(a)
				v := new(big.Int).SetUint64(b)
				v.Add(v, new(big.Int).SetUint64(carry))
				if sub {
					u.Sub(u, v)
				} else {
					u.Add(u, v)
				}
				var f uint64
				if u.Sign() < 0 || u.BitLen() > n {
					f |= CF
				}
				want := u.And(u, new(big.Int).SetUint64(mask(n))).Uint64()
				if want == 0 {
					f |= ZF
				}
				if want>>(n-1) != 0 {
					f |= SF
				}
				if bits.OnesCount8(byte(want))%2 == 0 {
					f |= PF
				}
				if (a^b^want)&16 != 0 {
					f |= AF
				}
				if (a>>(n-1) != b>>(n-1)) == sub && a>>(n-1) != want>>(n-1) {
					f |= OF
				}
				if n < 32 {
					want |= c.R[0] &^ mask(n)
				}
				if err := c.Execute(&i, nil); err != nil || c.R[0] != want || c.RFLAGS != 0x202|f {
					t.Fatalf("%s %#x,%#x cf=%d got %#x,%#x want %#x,%#x %v", i.String(), a, b, carry, c.R[0], c.RFLAGS, want, 0x202|f, err)
				}
			}
		}
	}
}

func TestSignedDivisionAndMultiplication(t *testing.T) {
	r := rand.New(rand.NewPCG(72, 64))
	for range 300 {
		a, b := int64(r.Uint64()), int64(r.Uint64()|1)
		c := CPU{}
		c.R[0], c.R[1] = uint64(a), uint64(b)
		execute(t, &c, nil, "4899", "48f7f9")
		if int64(c.R[0]) != a/b || int64(c.R[2]) != a%b {
			t.Fatal(c.R, a, b)
		}
		c.R[0] = uint64(a)
		execute(t, &c, nil, "48f7e9")
		p := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
		lo := new(big.Int).And(p, new(big.Int).SetUint64(^uint64(0))).Uint64()
		if c.R[0] != lo || int64(c.R[2]) != p.Rsh(p, 64).Int64() {
			t.Fatal(c.R, a, b)
		}
	}
}

func TestSIMDAndExtended(t *testing.T) {
	c := CPU{FCW: 0x37f, MXCSR: 0x1f80}
	m := &testMemory{limit: 8192}
	c.R[0] = 1024
	execute(t, &c, m, "660f76c0", "660f73f804", "660fd7c8", "660f7f00")
	if c.R[1] != 0xfff0 || m.data[1027] != 0 || m.data[1028] != 255 {
		t.Fatal(c)
	}
	le.PutUint64(m.data[1024:], math.Float64bits(-123.875))
	execute(t, &c, m, "f20f1000", "f2480f2cc8")
	if int64(c.R[1]) != -123 {
		t.Fatal(c)
	}
	le.PutUint64(m.data[1024:], 1<<62|1)
	execute(t, &c, m, "df28", "d9e8", "dec1", "df38")
	if got := le.Uint64(m.data[1024:]); got != 1<<62|2 || c.FTW != 0 {
		t.Fatal(got, c)
	}
	execute(t, &c, m, "d9e8", "d9eb", "480fae00")
	saved := c
	c = CPU{}
	c.R[0] = 1024
	execute(t, &c, m, "480fae08")
	if c.XMM != saved.XMM || c.ST != saved.ST || c.FSW != saved.FSW || c.FTW != saved.FTW || c.MXCSR != saved.MXCSR {
		t.Fatal(c, saved)
	}
}

func FuzzDecodeAndStep(f *testing.F) {
	f.Add([]byte{0x48, 0x89, 0xd8})
	f.Add([]byte{0xf3, 0x48, 0xa5})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 15 || len(b) == 0 {
			return
		}
		m := &testMemory{limit: 8192, executable: uint64(len(b))}
		copy(m.data[:], b)
		c := CPU{RFLAGS: 0x202, FCW: 0x37f}
		_ = c.Step(m)
	})
}

func TestDecodeConcurrentAddressSpaces(t *testing.T) {
	m := [2]testMemory{{executable: 4096}, {executable: 4096}}
	for k := range m {
		copy(m[k].data[:], []byte{0x48, 0x83, 0xc0, byte(k + 1)})
		t.Run(string(rune('A'+k)), func(t *testing.T) {
			t.Parallel()
			var c CPU
			for range 1000 {
				c.RIP = 0
				if err := c.Step(&m[k]); err != nil {
					t.Fatal(err)
				}
			}
			if c.R[ax] != uint64((k+1)*1000) {
				t.Fatal(c.R[ax])
			}
		})
	}
}

func TestIllegalAtPageEnd(t *testing.T) {
	m := &testMemory{executable: 4096}
	c := CPU{RIP: 4092}
	copy(m.data[4092:], []byte{0xf0, 0x48, 0x01, 0xd8})
	if err := c.Step(m); err != ErrIllegal || c.RIP != 4092 {
		t.Fatal(c.RIP, err)
	}
}
