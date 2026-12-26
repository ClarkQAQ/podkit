package linux

import "testing"

func TestRseq(t *testing.T) {
	p := notificationTask(t)
	const addr, cs, start, abort, sig = 0x1000, 0x1040, 0x2000, 0x3000, 0xd428bc00
	checkCall(t, p, -22, 293, addr+32, 33, 0, sig)
	p.Put32(addr+28, 0x12345678)
	checkCall(t, p, 0, 293, addr, 33, 0, sig)
	checkCall(t, p, 0, 293, addr, 33, 1, sig)
	if p.Uint64(addr+24)>>32 != 0x12345678 {
		t.Fatal("slice extension disabled but slice_ctrl modified")
	}
	checkCall(t, p, -22, 293, addr+1, 32, 0, sig)
	checkCall(t, p, -22, 293, addr, 20, 0, sig)
	checkCall(t, p, -14, 293, 0x6000, 32, 0, sig)
	checkCall(t, p, 0, 293, addr, 32, 0, sig)
	checkCall(t, p, -16, 293, addr, 32, 0, sig)
	checkCall(t, p, -1, 293, addr, 32, 1, sig+1)
	p.CPUs = 2
	p.Affinity = []byte{2}
	p.words(cs, 0, start, 12, abort)
	p.Put32(abort-4, sig)
	p.Put64(addr+8, cs)
	p.PC = start + 4
	if !p.resumeRseq() || p.PC != abort || p.Uint64(addr+8) != 0 || p.Uint64(addr) != 1<<32|1 || p.Uint64(addr+20) != 1<<32 {
		t.Fatal("preempted rseq did not restart on the new CPU")
	}
	p.Put64(addr+8, cs)
	p.PC = start + 12
	if !p.resumeRseq() || p.PC != start+12 || p.Uint64(addr+8) != 0 {
		t.Fatal("committed rseq was aborted")
	}
	p.Put64(addr+8, cs)
	p.PC = start
	p.Put32(abort-4, 0)
	if p.resumeRseq() {
		t.Fatal("bad abort signature")
	}
	checkCall(t, p, -38, 471)
	checkCall(t, p, 0, 293, addr, 32, 1, sig)
	if p.Uint64(addr) != 0xffffffff00000000 || p.Rseq.Addr != 0 {
		t.Fatal("rseq remained registered")
	}
}

func TestRseqSignalFrame(t *testing.T) {
	p := notificationTask(t)
	const sig = 0xd428bc00
	checkCall(t, p, 0, 293, 0x1000, 32, 0, sig)
	p.Put64(0x1008, 0x1100)
	p.words(0x1100, 0, 0x2000, 12, 0x3000)
	p.Put32(0x2ffc, sig)
	p.PC, p.X[31] = 0x2004, 0x5000
	// The handler runs a syscall so tick returns with its signal frame intact.
	if !p.Map(0x6000, 4096, 7, false) || !p.Put32(0x6000, 0xd2801588) || !p.Put32(0x6004, 0xd4000001) {
		t.Fatal("handler")
	}
	p.Actions[10] = [4]uint64{0x6000}
	p.signal(10)
	p.tick()
	if p.Exited || p.Uint64(0x1008) != 0 {
		t.Fatal("rseq interrupt failed")
	}
	p.sigreturn()
	if p.PC != 0x3000 {
		t.Fatalf("unexpected resume PC %#x", p.PC)
	}
}
