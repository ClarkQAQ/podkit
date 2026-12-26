package jit

import (
	"encoding/binary"
	"math"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestNativeOrdering(t *testing.T) {
	e := newEngine(t)
	for size := range uint32(4) {
		width := size << 30
		m := &testMemory{code: []uint32{
			width | 0x089ffd2a, 0xd5033bbf, width | 0x08dffd2b, width | 0x085ffd2c,
			width | 0x080dfd2e, width | 0x085f7d20, width | 0x08017d22, 0xf9800120, 0xd53b00e5,
			width | 0x085ffd2c, 0xd5033f5f,
		}}
		var c arm64.CPU
		c.NZCV = 0x70000000
		c.X[9] = 0x100
		c.X[2], c.X[10], c.X[14] = 0xabcdefab, 0x1020304050607080, 0xfedcba9876543210
		compare(t, e, m, c)
	}
}

func TestNativeReservation(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0xc85ffc01, 0xd4000001, 0xc803fc02}}
	var c arm64.CPU
	c.X[2] = 37
	m.data[0] = 10
	if n := e.Run(&c, m); n != 1 || c.X[1] != 10 || c.ExclusiveAddr != 0 || c.ExclusiveSize != 8 || c.ExclusiveData[0] != 10 {
		t.Fatalf("reservation: n=%d read=%d addr=%x size=%d", n, c.X[1], c.ExclusiveAddr, c.ExclusiveSize)
	}
	m.data[0] = 11
	c.PC = 8
	if n := e.Run(&c, m); n != 1 || c.X[3] != 1 || c.ExclusiveSize != 0 || m.data[0] != 11 {
		t.Fatalf("intervening write: n=%d status=%d data=%d", n, c.X[3], m.data[0])
	}
	for _, pc := range []uint64{0, 8} {
		c.PC, c.X[0] = pc, 3
		before := c
		if n := e.Run(&c, m); n != 0 || c != before || m.data[0] != 11 {
			t.Fatalf("unaligned access: n=%d pc=%x data=%d", n, c.PC, m.data[0])
		}
	}
	c.PC, c.X[0] = 8, 0
	if n := e.Run(&c, m); n != 0 || c.PC != 8 {
		t.Fatalf("no reservation: n=%d pc=%x", n, c.PC)
	}
}

func TestNativeExclusivePermissions(t *testing.T) {
	e := newEngine(t)
	s := memory.New(1)
	const code = pageSize
	const alias = pageSize * 256
	s.Map(code, pageSize, memory.Read|memory.Exec, false)
	s.Map(0, pageSize, memory.Write, false)
	s.Map(alias, pageSize, memory.Read, false)
	var bytes [12]byte
	binary.LittleEndian.PutUint32(bytes[:], 0xc85ffc01)
	binary.LittleEndian.PutUint32(bytes[4:], 0xc803fc02)
	binary.LittleEndian.PutUint32(bytes[8:], 0xc803fc02)
	s.Load(code, bytes[:])
	c := arm64.CPU{PC: code}
	c.X[0], c.X[2] = alias, 42
	if n := e.Run(&c, s); n != 1 || c.PC != code+4 || c.ExclusiveSize != 8 {
		t.Fatalf("read-only store: n=%d pc=%x", n, c.PC)
	}
	c.X[0], c.ExclusiveAddr = 0, 0
	if n := e.Run(&c, s); n != 0 || c.PC != code+4 || c.ExclusiveSize != 8 {
		t.Fatalf("write-only RMW: n=%d pc=%x", n, c.PC)
	}
	s.Protect(0, pageSize, memory.Read)
	if s.Uint64(0) != 0 || s.Uint64(alias) != 0 {
		t.Fatal("inaccessible target modified")
	}
}

func TestNativeBroadcast(t *testing.T) {
	e := newEngine(t)
	var c arm64.CPU
	c.X[1] = 0xfedcba9876543210
	c.NZCV = 0xc0000000
	for i := range c.V {
		for j := range c.V[i] {
			c.V[i][j] = byte(i*17 + j)
		}
	}
	for q := range uint32(2) {
		m := &testMemory{code: []uint32{0x0e010c20 | q<<30, 0x0e020c21 | q<<30, 0x0e040c22 | q<<30, 0x4e080c23, 0x4e040fe4}}
		for mode := range uint32(16) {
			if mode < 12 && mode&1 != 0 {
				continue
			}
			m.code = append(m.code, 0x0f000400|mode<<12|q<<30|(mode+5)|0x50000|0x140)
		}
		m.code = append(m.code, 0x4f00041f, 0x6f00e400)
		compare(t, e, m, c)
	}
}

func TestNativeFusedRounding(t *testing.T) {
	e := newEngine(t)
	m := &testMemory{code: []uint32{0x1f420c20}} // FMADD D0,D1,D2,D3
	for _, tc := range []struct {
		x, y, z float64
		native  bool
	}{
		{1, 1.125, 0.75, true}, {-3.25, 0.5, -1.5, true},
		{1 + 0x1p-27, 1 - 0x1p-27, -1, false}, // rounding the product would lose the entire result
		{0x1p-1022, 0.5, 1, false}, {0x1p1023, 2, -0x1p1023, false},
		{math.NaN(), 1, 1, false}, {1, 3, math.NaN(), false},
	} {
		c := arm64.CPU{NZCV: 0xd0000000}
		c.V[0][15] = 0xac
		for i, x := range []float64{tc.x, tc.y, tc.z} {
			binary.LittleEndian.PutUint64(c.V[i+1][:], math.Float64bits(x))
		}
		if tc.native {
			compare(t, e, m, c)
			continue
		}
		before := c
		if n := e.Run(&c, m); n != 0 || c != before {
			t.Fatalf("inexact input %+v retired %d instructions", tc, n)
		}
	}
}
