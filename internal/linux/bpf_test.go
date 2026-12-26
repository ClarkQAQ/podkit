package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/x86"
)

func bpfAttributes(p *task, kind, keySize, flags uint64) {
	p.Write(0x1000, make([]byte, 256))
	p.words(0x1000, kind|keySize<<32, 8|2<<32, flags)
	p.Write(0x101c, []byte("guest.data"))
}

func TestBPFMapABI(t *testing.T) {
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		t.Run(platform, func(t *testing.T) {
			p := notificationTask(t)
			p.Platform = platform
			if !p.Map(0x5000, 4096, 5, false) {
				t.Fatal("code")
			}
			if p.isX86() {
				p.Load(0x5000, []byte{0x0f, 5})
				p.X86 = &x86.CPU{RFLAGS: 0x202}
			} else {
				p.Load(0x5000, []byte{1, 0, 0, 0xd4})
			}
			call := func(want int64, cmd, size uint64) {
				t.Helper()
				p.PC = 0x5000
				if p.isX86() {
					r := &p.X86.R
					r[0], r[7], r[6], r[2] = 321, cmd, 0x1000, size
				} else {
					p.X[8], p.X[0], p.X[1], p.X[2] = 280, cmd, 0x1000, size
				}
				p.runSerial(1)
				if got := int64(p.X[0]); p.Exited || got != want || p.PC == 0x5000 {
					t.Fatalf("cmd %d: got %d, want %d", cmd, got, want)
				}
			}
			bpfAttributes(p, bpfHash, 4, 1)
			call(0, bpfCreate, 168)
			if !p.clo[0] || p.ready(0, 5) != 8 {
				t.Fatal("map descriptor flags")
			}
			p.words(0x1000, 0, 0x2000, 0x2010, 2)
			p.Put32(0x2000, 7)
			p.Put64(0x2010, 0xfeed)
			call(-2, bpfUpdate, 32)
			p.Put64(0x1018, 1)
			call(0, bpfUpdate, 32)
			call(-17, bpfUpdate, 32)
			p.Put32(0x2000, 8)
			call(0, bpfUpdate, 32)
			p.Put32(0x2000, 9)
			call(-7, bpfUpdate, 32)
			p.words(0x1000, 0, 0, 0x2010)
			call(0, bpfNext, 24)
			first := uint32(p.Uint64(0x2010))
			p.Put64(0x1008, 0x2010)
			call(0, bpfNext, 24)
			if second := uint32(p.Uint64(0x2010)); second == first || first+second != 15 {
				t.Fatal(first, second)
			}
			call(-2, bpfNext, 24)
			p.Put64(0x1008, 0x2000)
			call(0, bpfNext, 24)
			p.Put32(0x2000, 7)
			call(0, bpfLookup, 24)
			if p.Uint64(0x2010) != 0xfeed {
				t.Fatal("map retained user buffer")
			}
			call(0, bpfLookupDelete, 24)
			call(-2, bpfLookup, 24)
			p.Put32(0x2000, 8)
			call(0, bpfDelete, 16)
			call(-2, bpfDelete, 16)
			p.words(0x2000, 7|8<<32)
			p.words(0x2010, 70, 80)
			p.words(0x1000, 0, 0x2100, 0x2000, 0x2010, 2, 0, 0)
			call(0, bpfUpdateBatch, 56)
			p.words(0x2010, 0, 0)
			call(-2, bpfLookupBatch, 56)
			if p.Uint64(0x1020) != 2 || p.Uint64(0x2010)+p.Uint64(0x2018) != 150 {
				t.Fatal("hash batch lookup")
			}
			call(0, bpfDeleteBatch, 56)
			call(0, bpfUpdateBatch, 56)
			call(-2, bpfLookupDeleteBatch, 56)
			if p.Uint64(0x1020) != 2 || len(p.fds[0].bpf.Values) != 0 {
				t.Fatal("hash batch removal")
			}
			p.words(0x1000, 128<<32, 0x3000)
			call(0, bpfInfo, 16)
			if p.Uint64(0x1000) != 104<<32 || p.Uint64(0x3000) != 1|1<<32 || p.Uint64(0x3008) != 4|8<<32 || p.Uint64(0x3010) != 2|1<<32 {
				t.Fatal("map info layout")
			}
			if name, _ := p.String(0x3018); name != "guest.data" {
				t.Fatal(name)
			}
			checkCall(t, p, 0, 57, 0)
			call(-77, bpfInfo, 16)
			call(-9, bpfLookup, 24)
		})
	}
}

func TestBPFArrayAccessAndFreeze(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfArray, 4, 0)
	checkCall(t, p, 0, 280, bpfCreate, 0x1000, 16)
	p.words(0x1000, 0, 0x2000, 0x2010, 1)
	p.Put64(0x2010, 42)
	checkCall(t, p, -17, 280, bpfUpdate, 0x1000, 32)
	checkCall(t, p, 0, 280, bpfLookup, 0x1000, 24)
	if p.Uint64(0x2010) != 0 {
		t.Fatal("array not zero-initialized")
	}
	p.Put64(0x2010, 17)
	p.Put64(0x1018, 2)
	checkCall(t, p, 0, 280, bpfUpdate, 0x1000, 32)
	checkCall(t, p, -22, 280, bpfDelete, 0x1000, 16)
	checkCall(t, p, 0, 280, bpfNext, 0x1000, 24)
	if p.Uint64(0x2010) != 1 {
		t.Fatal("array next key")
	}
	p.Put32(0x2000, 1)
	checkCall(t, p, -2, 280, bpfNext, 0x1000, 24)
	p.Put32(0x2000, 2)
	checkCall(t, p, -2, 280, bpfLookup, 0x1000, 24)
	checkCall(t, p, -7, 280, bpfUpdate, 0x1000, 24)
	checkCall(t, p, 0, 280, bpfNext, 0x1000, 24)
	if p.Uint64(0x2010) != 0 {
		t.Fatal("next after unknown key")
	}
	checkCall(t, p, 1, 23, 0)
	checkCall(t, p, 0, 280, bpfFreeze, 0x1000, 4)
	p.Put32(0x1000, 1)
	p.Put32(0x2000, 0)
	checkCall(t, p, -1, 280, bpfFreeze, 0x1000, 4)
	checkCall(t, p, -1, 280, bpfUpdate, 0x1000, 24)
	checkCall(t, p, -1, 280, bpfDelete, 0x1000, 16)
	checkCall(t, p, 0, 280, bpfLookup, 0x1000, 24)
	if p.Uint64(0x2010) != 17 {
		t.Fatal("frozen value changed")
	}
}

func TestBPFValidation(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfHash, 4, 0)
	checkCall(t, p, -7, 280, 0, 0, 4097)
	checkCall(t, p, -14, 280, 0, 0, 168)
	checkCall(t, p, -22, 280, 0, 0, 0)
	checkCall(t, p, -22, 280, 99, 0, 0)
	p.Put32(0x1000+168, 1)
	checkCall(t, p, -7, 280, 0, 0x1000, 172)
	p.Put32(0x1000+92, 1)
	checkCall(t, p, -22, 280, 0, 0x1000, 168)
	p.Write(0x101c, []byte("bad-name"))
	checkCall(t, p, -22, 280, 0, 0x1000, 44)
	bpfAttributes(p, bpfHash, 4, 64)
	checkCall(t, p, -1, 280, 0, 0x1000, 20)
	bpfAttributes(p, bpfArray, 8, 0)
	checkCall(t, p, -22, 280, 0, 0x1000, 16)
	bpfAttributes(p, bpfArray, 4, bpfReadOnly|bpfWriteOnly)
	checkCall(t, p, -22, 280, 0, 0x1000, 20)
	p.Put32(0x1010, bpfReadOnly)
	checkCall(t, p, 0, 280, 0, 0x1000, 20)
	p.Put32(0x1010, bpfWriteOnly)
	checkCall(t, p, 1, 280, 0, 0x1000, 20)
	p.words(0x1000, 0, 0x2000, 0x3000, 0)
	checkCall(t, p, -1, 280, bpfUpdate, 0x1000, 32)
	checkCall(t, p, -1, 280, bpfFreeze, 0x1000, 4)
	checkCall(t, p, -14, 280, bpfLookup, 0x1000, 16)
	checkCall(t, p, -22, 280, bpfDelete, 0x1000, 24)
	p.Put32(0x1000, 1)
	checkCall(t, p, -1, 280, bpfLookup, 0x1000, 32)
	checkCall(t, p, -1, 280, bpfNext, 0x1000, 24)
	checkCall(t, p, -1, 280, 12, 0x1000, 8)
	checkCall(t, p, -1, 280, 14, 0x1000, 4)
	p.words(0x1000, 2|1<<32)
	checkCall(t, p, -1, 280, 5, 0x1000, 8)
	p.words(0x1000, 1|1<<32)
	checkCall(t, p, -95, 280, 5, 0x1000, 8)
}

func TestBPFSnapshot(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfHash, 8, 0)
	checkCall(t, p, 0, 280, bpfCreate, 0x1000, 44)
	checkCall(t, p, 1, 23, 0)
	p.words(0x1000, 0, 0x2000, 0x2010)
	p.Put64(0x2000, 0xff0000abcd)
	p.Put64(0x2010, 0x1234)
	checkCall(t, p, 0, 280, bpfUpdate, 0x1000, 24)
	checkCall(t, p, 0, 280, bpfFreeze, 0x1000, 4)
	r := restoreIPC(t, p).tasks[1]
	checkCall(t, r, 0, 57, 0)
	r.Put32(0x1000, 1)
	r.Put64(0x2010, 0)
	checkCall(t, r, -1, 280, bpfUpdate, 0x1000, 24)
	checkCall(t, r, 0, 280, bpfLookup, 0x1000, 24)
	if r.Uint64(0x2010) != 0x1234 {
		t.Fatal("lost BPF snapshot data")
	}
	bpfAttributes(r, bpfArray, 4, 0)
	checkCall(t, r, 0, 280, bpfCreate, 0x1000, 16)
	if r.fds[0].bpf.ID == r.fds[1].bpf.ID {
		t.Fatal("reused live map ID")
	}
}

func checkBPFBatch(t *testing.T, p *task, cmd uint64, errno int64, done uint32) {
	t.Helper()
	checkCall(t, p, errno, 280, cmd, 0x1000, 56)
	if got := uint32(p.Uint64(0x1020)); got != done {
		t.Fatalf("batch %d count = %d, want %d", cmd, got, done)
	}
}

func TestBPFHashBatchCursor(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfHash, 1, 0)
	p.Put32(0x100c, 3)
	checkCall(t, p, 0, 280, bpfCreate, 0x1000, 44)
	// For a zero seed these one-byte keys occupy buckets 0, 2 and 2.
	p.fds[0].bpf.Seed = 0
	p.Write(0x2000, []byte{7, 3, 4})
	p.words(0x3000, 70, 30, 40)
	p.words(0x1000, 0, 0x1100, 0x2000, 0x3000, 3, 0, 0)
	checkBPFBatch(t, p, bpfUpdateBatch, 0, 3)
	p.Put64(0x1100, ^uint64(0))
	p.Put32(0x1020, 2)
	checkBPFBatch(t, p, bpfLookupBatch, 0, 1)
	if p.Uint64(0x1100) != 0xffffffff00000002 || byte(p.Uint64(0x2000)) != 7 || p.Uint64(0x3000) != 70 {
		t.Fatal("hash cursor must hold a 32-bit bucket number")
	}
	p.words(0x1200, 0, 0, 0x1300)
	checkCall(t, p, 0, 280, bpfNext, 0x1200, 24)
	if p.Uint64(0x1300) != 7 {
		t.Fatal("single and batch key order disagree")
	}
	p.Put64(0x1000, 0x1100)
	checkBPFBatch(t, p, bpfLookupDeleteBatch, -28, 0)
	if len(p.fds[0].bpf.Values) != 3 {
		t.Fatal("undersized buffer split a bucket")
	}
	p = restoreIPC(t, p).tasks[1]
	p.Put32(0x1020, 2)
	checkBPFBatch(t, p, bpfLookupBatch, -2, 2)
	if uint32(p.Uint64(0x1100)) != 4 || p.Uint64(0x3000)+p.Uint64(0x3008) != 70 {
		t.Fatal("wrong end cursor or bucket contents")
	}
	p.Put64(0x1008, 0)
	checkBPFBatch(t, p, bpfLookupBatch, -2, 0)
	p.Put32(0x1100, 2)
	p.Put64(0x1018, 0)
	p.Put32(0x1020, 2)
	checkBPFBatch(t, p, bpfLookupDeleteBatch, -14, 0)
	if len(p.fds[0].bpf.Values) != 1 {
		t.Fatal("a failed copyout should still remove both entries")
	}
	p.words(0x1000, 0, 0, 0x2000, 0x3000, 1, 0, 0)
	checkBPFBatch(t, p, bpfLookupBatch, -14, 0)
	p.Put64(0x1008, 0x1100)
	p.Put32(0x1020, 1)
	checkBPFBatch(t, p, bpfLookupDeleteBatch, -2, 1)
	checkBPFBatch(t, p, bpfLookupBatch, -2, 0)
	p.Put32(0x1020, 1)
	checkBPFBatch(t, p, bpfUpdateBatch, 0, 1)
	p.Put64(0x3000, 0)
	checkBPFBatch(t, p, bpfLookupBatch, -2, 1)
	if p.Uint64(0x3000) != 70 {
		t.Fatal("stale hash index after reinserting a deleted key")
	}
}

func TestBPFArrayBatch(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfArray, 4, 0)
	checkCall(t, p, 0, 280, bpfCreate, 0x1000, 44)
	p.Put64(0x2000, 1|2<<32)
	p.words(0x3000, 42, 84)
	p.words(0x1000, 0, 0x1100, 0x2000, 0x3000, 2, 0, 1)
	checkBPFBatch(t, p, bpfUpdateBatch, -7, 1)
	checkBPFBatch(t, p, bpfLookupBatch, 0, 1)
	if p.Uint64(0x1100) != 0 || uint32(p.Uint64(0x2000)) != 0 || p.Uint64(0x3000) != 0 {
		t.Fatal("first array result")
	}
	p.Put64(0x1000, 0x1100)
	checkBPFBatch(t, p, bpfLookupBatch, 0, 1)
	if p.Uint64(0x1100) != 1 || uint32(p.Uint64(0x2000)) != 1 || p.Uint64(0x3000) != 42 {
		t.Fatal("second array result")
	}
	checkBPFBatch(t, p, bpfLookupBatch, -2, 0)
	p.Put32(0x1100, 99)
	p.Put32(0x1020, ^uint32(0))
	checkBPFBatch(t, p, bpfLookupBatch, -2, 2)
	if p.Uint64(0x2000) != 1<<32 || p.Uint64(0x3008) != 42 {
		t.Fatal("array iteration did not restart at zero")
	}
	checkBPFBatch(t, p, bpfDeleteBatch, -524, 2)
	checkBPFBatch(t, p, bpfLookupDeleteBatch, -524, 2)
	p.words(0x1000, 0, 0, 0x2000, 0x3000, 1, 0, 0)
	checkBPFBatch(t, p, bpfLookupBatch, -14, 1)
	p.words(0x1000, 0, 0x1100, 0x2000, 0x4ff8, 2, 0, 0)
	checkBPFBatch(t, p, bpfLookupBatch, -14, 0)
	p.Put64(0x2000, 7)
	p.Put64(0x1018, 0)
	p.Put32(0x1020, 1)
	checkBPFBatch(t, p, bpfUpdateBatch, -14, 0)
}

func TestBPFPartialBatchAndFlags(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfHash, 4, 0)
	checkCall(t, p, 0, 280, bpfCreate, 0x1000, 44)
	p.words(0x1000, 1, 1, 0x2000, 0x3000, 3, 0, 1)
	p.words(0x2000, 1|2<<32, 3)
	p.words(0x3000, 10, 20, 30)
	checkBPFBatch(t, p, bpfUpdateBatch, -7, 2)
	checkBPFBatch(t, p, bpfLookupBatch, -22, 2)
	p.Put64(0x1030, 0)
	checkBPFBatch(t, p, bpfLookupBatch, -14, 0)
	p.Put64(0x1030, 1)
	p.Put32(0x1020, 3)
	for _, flags := range []uint64{1, 2, 4, 8, 16, 1 << 32} {
		p.Put64(0x1028, flags)
		checkBPFBatch(t, p, bpfUpdateBatch, -22, 3)
	}
	p.Put64(0x1028, 0)
	p.Put64(0x1018, 0)
	checkBPFBatch(t, p, bpfDeleteBatch, -2, 2)
	p.Put64(0x1018, 0x4ff8)
	p.Put64(0x4ff8, 17)
	checkBPFBatch(t, p, bpfUpdateBatch, -14, 1)
	p.Put32(0x4ffc, 1)
	p.Put64(0x1010, 0x4ffc)
	p.Put32(0x1020, 2)
	checkBPFBatch(t, p, bpfDeleteBatch, -14, 1)
	p.Put32(0x1024, 42)
	checkBPFBatch(t, p, bpfDeleteBatch, -9, 1)
	p.Put32(0x1038, 1)
	checkCall(t, p, -22, 280, bpfUpdateBatch, 0x1000, 57)
	p.words(0x1000, 0, 0, 0, 0, 0, 0, 0)
	checkBPFBatch(t, p, bpfUpdateBatch, 0, 0)
	p.Put32(0x1020, 1)
	if !p.Protect(0x1000, 4096, 1) {
		t.Fatal("read-only attributes")
	}
	checkBPFBatch(t, p, bpfUpdateBatch, -14, 1)
}

func TestBPFBatchPermissions(t *testing.T) {
	p := notificationTask(t)
	for i, flags := range []uint64{bpfReadOnly, bpfWriteOnly, 0} {
		bpfAttributes(p, bpfHash, 4, flags)
		checkCall(t, p, int64(i), 280, bpfCreate, 0x1000, 44)
	}
	p.words(0x1000, 0, 0x1100, 0x2000, 0x3000, 1, 0, 0)
	for _, cmd := range []uint64{bpfUpdateBatch, bpfDeleteBatch, bpfLookupDeleteBatch} {
		checkBPFBatch(t, p, cmd, -1, 1)
	}
	p.Put32(0x1024, 1)
	checkBPFBatch(t, p, bpfLookupBatch, -1, 1)
	checkBPFBatch(t, p, bpfLookupDeleteBatch, -1, 1)
	checkBPFBatch(t, p, bpfUpdateBatch, 0, 1)
	p.Put32(0x1024, 2)
	checkBPFBatch(t, p, bpfUpdateBatch, 0, 1)
	p.Put32(0x1000, 2)
	checkCall(t, p, 0, 280, bpfFreeze, 0x1000, 4)
	p.Put32(0x1000, 0)
	for _, cmd := range []uint64{bpfLookupDeleteBatch, bpfUpdateBatch, bpfDeleteBatch} {
		checkBPFBatch(t, p, cmd, -1, 1)
	}
	checkBPFBatch(t, p, bpfLookupBatch, -2, 1)
}

func TestBPFKeyHash(t *testing.T) {
	var key [25]byte
	for i := range key {
		key[i] = byte(i)
	}
	for n, want := range map[int]uint32{1: 0x9210660c, 4: 0x2dafadce, 12: 0x5a5351df, 13: 0x44c1149e, 24: 0xb018451b, 25: 0x6974383f} {
		if got := bpfKeyHash(key[:n], 12345); got != want {
			t.Fatalf("key length %d: %x, want %x", n, got, want)
		}
	}
}

func TestUnprivilegedBPFPolicy(t *testing.T) {
	p := notificationTask(t)
	bpfAttributes(p, bpfArray, 4, 0)
	for _, policy := range []uint8{1, 2} {
		p.UnprivilegedBPFDisabled = policy
		checkCall(t, p, -1, 280, bpfCreate, 0x1000, 72)
		checkCall(t, p, -7, 280, bpfCreate, 0x1000, 4097)
	}
	p.UnprivilegedBPFDisabled = 0
	checkCall(t, p, 0, 280, bpfCreate, 0x1000, 72)
}
