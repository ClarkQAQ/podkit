package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestX86TraceSyscalls(t *testing.T) {
	p := notificationTask(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Platform, p.Interpret, p.Stopped, p.next = "linux/amd64", true, true, p.ID
	p.X86 = &x86.CPU{RFLAGS: 0x202, FS: 0x1122, GS: 0x3344, MXCSR: 0x1f80}
	checkCall(t, p, 2, 220, 17)
	q := p.tasks[2]
	q.Stopped = false
	defer q.exit(0, 0, nil)
	checkCall(t, q, 0, 117, 0)
	q.signal(19)
	checkCall(t, p, 2, 260, 2, 0x1800, 0)
	trace := func(want int64, req, addr, data uint64) {
		t.Helper()
		checkCall(t, p, want, 117, req, 2, addr, data)
	}
	step := func() {
		t.Helper()
		trace(0, 24, 0, 0)
		q.tick()
		checkCall(t, p, 2, 260, 2, 0x1800, 0)
		if got := uint32(p.Uint64(0x1800)); got != 0x857f {
			t.Fatalf("trace stop: %#x", got)
		}
	}
	trace(0, 0x4200, 0, 1)
	if !q.Protect(0x3000, 4096, 7) || !q.Write(0x3000, []byte{0x48, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05}) {
		t.Fatal("write SYSCALL")
	}
	q.PC = 0x3000
	c := q.X86
	for i := range c.R {
		c.R[i] = 0x100 + uint64(i)
	}
	c.R[0] = 2 // open is translated to openat internally
	step()
	trace(80, 0x420e, 80, 0x1900)
	if p.Uint64(0x1900) != 0xc000003e00000001 || p.Uint64(0x1908) != 0x3003 || p.Uint64(0x1910) != 0x104 || p.Uint64(0x1918) != 2 {
		t.Fatal("incorrect syscall entry metadata")
	}
	for i, reg := range []int{7, 6, 2, 10, 8, 9} {
		if got := p.Uint64(0x1920 + 8*uint64(i)); got != c.R[reg] {
			t.Fatalf("argument %d: got %#x want %#x", i, got, c.R[reg])
		}
	}
	const regs = 0x2000
	trace(0, 12, 0, regs)
	want := []uint64{0x10f, 0x10e, 0x10d, 0x10c, 0x105, 0x103, 0x202, 0x10a, 0x109, 0x108, ^uint64(37), 0x3003, 0x102, 0x106, 0x107, 2, 0x3003, 0x33, 0x202, 0x104, 0x2b, 0x1122, 0x3344, 0, 0, 0, 0}
	for i, x := range want {
		if v := p.Uint64(regs + 8*uint64(i)); v != x {
			t.Fatalf("register %d: got %#x want %#x", i, v, x)
		}
	}
	trace(-5, 6, 17*8, 0)
	trace(-5, 3, 1, regs)
	trace(-14, 12, 0, 0)
	trace(0, 3, 15*8, 0x1800)
	if p.Uint64(0x1800) != 2 {
		t.Fatal("PEEKUSER orig_rax")
	}
	p.Put64(regs+15*8, 39) // replace open with getpid
	p.Put64(regs+16*8, 0x3005)
	p.Put64(regs+11*8, 0xabcd)
	p.Put64(regs+6*8, 0x1234)
	p.Put64(regs+21*8, 0x5678)
	trace(0, 13, 0, regs)
	step()
	trace(33, 0x420e, 80, 0x1900)
	if p.Uint64(0x1900) != 0xc000003e00000002 || p.Uint64(0x1918) != 2 || byte(p.Uint64(0x1920)) != 0 {
		t.Fatal("incorrect syscall exit metadata")
	}
	if c.R[0] != 2 || c.R[1] != 0xabcd || c.R[11] != 0x1234 || c.FS != 0x5678 || q.PC != 0x3005 {
		t.Fatalf("lost registers after resume: %+v", c)
	}
	p.words(0x1900, regs, 512)
	trace(0, 0x4204, 1, 0x1900)
	if p.Uint64(0x1908) != 216 || p.Uint64(regs+15*8) != 39 || p.Uint64(regs+16*8) != 0x3005 {
		t.Fatal("NT_PRSTATUS")
	}
	p.words(0x1900, regs, 8)
	p.Put64(regs, 42)
	trace(0, 0x4205, 1, 0x1900)
	if c.R[15] != 42 || c.R[0] != 2 {
		t.Fatal("partial register write")
	}
	c.XMM[1][0] = 0x65
	trace(0, 14, 0, regs)
	if p.Uint64(regs+176) != 0x65 {
		t.Fatal("FP register read")
	}
	p.Put64(regs+176, 0x44)
	p.words(0x1900, regs, 512)
	trace(0, 0x4205, 2, 0x1900)
	if c.XMM[1][0] != 0x44 {
		t.Fatal("FP register write")
	}
	step()
	trace(0, 6, 15*8, ^uint64(0)) // suppress open and supply -EBADF
	trace(0, 6, 10*8, ^uint64(8))
	step()
	trace(33, 0x420e, 80, 0x1900)
	if int64(p.Uint64(0x1918)) != -9 || byte(p.Uint64(0x1920)) != 1 {
		t.Fatal("syscall suppression or is_error")
	}
	trace(0, 17, 0, 0)
	if q.suspended() || q.Ptrace != nil {
		t.Fatal("detach")
	}
}
