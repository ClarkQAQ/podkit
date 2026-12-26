package x86

import "testing"

func TestXStateCPUID(t *testing.T) {
	c := CPU{}
	m := &testMemory{}
	c.R[ax] = 1
	execute(t, &c, m, "0fa2")
	if c.R[cx]>>26&7 != 3 {
		t.Fatal("expected XSAVE and OSXSAVE, without AVX")
	}
	c.R[ax], c.R[cx] = 13, 0
	execute(t, &c, m, "0fa2")
	if c.R[ax] != XStateMask || c.R[bx] != XStateSize || c.R[cx] != XStateSize || c.R[dx] != 0 {
		t.Fatal("CPUID.0D.0 does not describe the XSAVE image")
	}
	c.R[ax], c.R[cx] = 13, 1
	execute(t, &c, m, "0fa2")
	if c.R[ax] != 0 {
		t.Fatal("unexpected optimized XSAVE feature")
	}
	c.R[ax], c.R[cx] = 13, 9
	execute(t, &c, m, "0fa2")
	if c.R[ax] != 8 || c.R[bx] != pkruOffset {
		t.Fatal("wrong PKRU component")
	}
	c.R[cx] = 0
	execute(t, &c, m, "0f01d0")
	if c.R[ax] != XStateMask || c.R[dx] != 0 {
		t.Fatal("XCR0 does not match CPUID")
	}
}

func TestXStateSelectiveRestore(t *testing.T) {
	m := &testMemory{limit: 8192}
	c := CPU{FCW: 0x37f, FSW: 3 << 11, FTW: 8, MXCSR: 0x1f80, PKRU: 0x55555558}
	c.XMM[5][3], c.ST[3][8] = 99, 42
	c.R[di], c.R[ax] = 4096, 3
	b := m.data[4096:]
	b[464], b[pkruOffset] = 7, 33
	execute(t, &c, m, "480fae27") // XSAVE64 (RDI)
	if le.Uint64(b[512:]) != 3 || b[464] != 7 || b[pkruOffset] != 33 {
		t.Fatal("legacy component save touched unrelated bytes")
	}
	c.R[ax] = 1 << 9
	c.XMM[5][3] = 0
	execute(t, &c, m, "0fae27") // XSAVE (RDI)
	if le.Uint64(b[512:]) != XStateMask || le.Uint32(b[pkruOffset:]) != c.PKRU || b[464] != 7 {
		t.Fatal("disjoint XSAVE lost other state")
	}
	c.ResetXState(0)
	execute(t, &c, m, "480fae2f") // XRSTOR64 (RDI)
	if c.PKRU != 0x55555558 || c.XMM[5][3] != 0 || c.ST[3][8] != 0 {
		t.Fatal("XRSTOR modified unselected components")
	}
	c.R[ax] = 3
	execute(t, &c, m, "0fae2f") // XRSTOR (RDI)
	if c.XMM[5][3] != 99 || c.ST[3][8] != 42 || c.FTW != 8 || c.PKRU != 0x55555558 {
		t.Fatal("x87, SSE or PKRU mismatch")
	}
	le.PutUint64(b[512:], 3)
	c.R[ax] = 1 << 9
	m.limit = 4096 + 576
	execute(t, &c, m, "480fae2f")
	if c.PKRU != 0 {
		t.Fatal("missing PKRU component must initialize without reading past the header")
	}
}

func TestXStateFaults(t *testing.T) {
	m := &testMemory{limit: 8192, executable: 4096}
	c := CPU{PKRU: 4}
	c.R[ax], c.R[di] = XStateMask, 4096
	check := func(want error, code ...byte) {
		t.Helper()
		copy(m.data[:], code)
		before := c
		if err := c.Step(m); err != want || c != before {
			t.Fatalf("instruction %x returned %v or changed CPU on failure", code, err)
		}
	}
	c.R[cx] = 1
	check(ErrProtection, 0x0f, 0x01, 0xd0) // XGETBV, unsupported XCR
	c.R[cx] = 0
	check(ErrProtection, 0x0f, 0x01, 0xd1) // XSETBV is privileged
	c.R[di]++
	check(ErrProtection, 0x0f, 0xae, 0x27)
	c.R[di]--
	for _, off := range []int{26, 513, 520, 575} {
		m.data[4096+off] = 0x80
		check(ErrProtection, 0x0f, 0xae, 0x2f)
		m.data[4096+off] = 0
	}
	le.PutUint64(m.data[4096+512:], 1<<9)
	m.limit = 4096 + 576
	check(ErrFault, 0x0f, 0xae, 0x2f)
	if err := c.StepParallel(m); err != errSerial {
		t.Fatal("parallel XRSTOR was not serialized")
	}
}
