package linux

import (
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestPKeyAllocation(t *testing.T) {
	p := cpuGroup(t, Options{Platform: "linux/arm64", CPUs: 1, Interpret: true}).tasks[1]
	for _, rights := range []uint64{0, 4, 8, 15} {
		checkCall(t, p, -28, 289, 0, rights)
	}
	checkCall(t, p, -22, 289, 0, 16)
	checkCall(t, p, 0, 290, 0)
	checkCall(t, p, -28, 289, 0, 0)
	checkCall(t, p, -22, 288, 4096, 1, 3, 0)

	p = cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1, Interpret: true}).tasks[1]
	checkCall(t, p, -22, 289, 0, 4)
	for i := 1; i < 16; i++ {
		checkCall(t, p, int64(i), 289, 0, 0)
	}
	checkCall(t, p, -28, 289, 0, 0)
	checkCall(t, p, -22, 290, 16)
	checkCall(t, p, 0, 290, 15)
	checkCall(t, p, -22, 290, 15)
	checkCall(t, p, 15, 289, 0, 2)
	checkCall(t, p, 0, 288, 4096, 1, 3, 15)
	if p.Put64(4096, 42) || p.Pointer(4096, 8, false) == 0 {
		t.Fatal("wrong permissions at the top PKRU bits")
	}
	checkCall(t, p, 0, 290, 15)
	if p.Put64(4096, 42) {
		t.Fatal("free changed a live mapping")
	}
	checkCall(t, p, 15, 289, 0, 0)
	if !p.Put64(4096, 42) {
		t.Fatal("reallocation did not restore write permission")
	}
}

func TestPKeySharedSpaceAndSnapshot(t *testing.T) {
	k := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 2, Interpret: true})
	p, peer := k.tasks[1], k.tasks[2]
	checkCall(t, p, 1, 289, 0, 0)
	checkCall(t, p, 0, 288, 4096, 1, 3, 1)
	if !p.Put64(4096, 42) {
		t.Fatal("key owner cannot write")
	}
	peer.prepareTick()
	if peer.Pointer(4096, 8, false) != 0 {
		t.Fatal("preexisting thread acquired foreign key rights")
	}
	p.prepareTick()
	fork := p.tasks[int(p.clone(17, 0, 0, 0, 0))]
	thread := p.tasks[int(p.clone(0x10900, 0, 0, 0, 0))]
	if fork.Space == p.Space || thread.Space != p.Space || thread.X86 == p.X86 || fork.X86.PKRU != p.X86.PKRU || fork.Uint64(4096) != 42 {
		t.Fatal("invalid clone inheritance")
	}
	checkCall(t, fork, 0, 290, 1)
	checkCall(t, fork, 0, 288, 4096, 4096, 3, 0)
	if p.Keys != 3 || p.ProtectionKeys[4096] != 1 {
		t.Fatal("child changed parent mapping")
	}
	checkCall(t, thread, 0, 290, 1)
	checkCall(t, thread, 1, 289, 0, 2)
	if thread.Put64(4096, 43) || thread.Uint64(4096) != 42 || p.X86.PKRU == thread.X86.PKRU {
		t.Fatal("write-disable leaked between threads")
	}
	restored := restoreIPC(t, p)
	readWrite, denied, child, readOnly := restored.tasks[1], restored.tasks[2], restored.tasks[fork.ID], restored.tasks[thread.ID]
	for _, tc := range []struct {
		task        *task
		read, write bool
	}{
		{readWrite, true, true}, {denied, false, false}, {child, true, true}, {readOnly, true, false},
	} {
		task := tc.task
		task.prepareTick()
		if (task.Pointer(4096, 8, false) != 0) != tc.read || (task.Pointer(4096, 8, true) != 0) != tc.write {
			t.Fatalf("restored task %d PKRU=%#x keys=%#x", task.ID, task.X86.PKRU, task.Keys)
		}
	}
	if readWrite.Space != denied.Space || readWrite.Space != readOnly.Space || child.Space == readWrite.Space || child.Keys != 1 || readWrite.Keys != 3 {
		t.Fatal("snapshot lost key ownership")
	}
}

func TestPKeyMprotectPrefix(t *testing.T) {
	p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1, Interpret: true}).tasks[1]
	checkCall(t, p, 1, 289, 0, 1)
	checkCall(t, p, -12, 288, 4096, 8192, 3, 1)
	if p.Pointer(4096, 1, false) != 0 || p.ProtectionKeys[8192] != 0 {
		t.Fatal("mapped prefix not protected")
	}
	if !strings.Contains(string(p.procMaps(true)), "ProtectionKey: 1\n") {
		t.Fatal("missing smaps protection key")
	}
	checkCall(t, p, 0, 226, 4096, 4096, 3)
	if p.Pointer(4096, 1, false) != 0 {
		t.Fatal("ordinary mprotect dropped protection key")
	}
	checkCall(t, p, 4096, 216, 4096, 4096, 8192, 0)
	if p.ProtectionKeys[8192] != 1 {
		t.Fatal("new page lost key on expansion")
	}
	checkCall(t, p, 12288, 216, 8192, 4096, 4096, 7, 12288)
	if p.ProtectionKeys[12288] != 1 || p.ProtectionKeys[8192] != 1 {
		t.Fatal("MREMAP_DONTUNMAP lost key")
	}
	p.Unmap(8192, 4096)
	if !p.MapAnonymous(8192, 4096, 3) || !p.Put64(8192, 2) {
		t.Fatal("replacement mapping inherited stale rights")
	}
}

func TestPKeyInstructionsAndFault(t *testing.T) {
	for _, interpret := range []bool{true, false} {
		p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1, Interpret: interpret}).tasks[1]
		checkCall(t, p, 1, 289, 0, 0)
		checkCall(t, p, 0, 288, 4096, 4096, 3, 1)
		p.Actions[11][0] = 128
		if !p.Write(0, []byte{0x0f, 1, 0xef, 0x0f, 1, 0xee, 0x8b, 0x07}) {
			t.Fatal("code")
		}
		p.X86.R[0], p.X86.R[7] = 4, 4096
		p.runSerial(3)
		if p.PC != 6 || p.X86.R[0] != 4 || p.X86.PKRU != 4 || p.Fault != 4096 || p.Pending&(1<<10) == 0 {
			t.Fatalf("pc=%d pkru=%#x pending=%#x fault=%#x", p.PC, p.X86.PKRU, p.Pending, p.Fault)
		}
		var info [128]byte
		p.dequeueSignal(11).encode(11, info[:])
		if le.Uint32(info[8:]) != 4 || le.Uint64(info[16:]) != 4096 || le.Uint32(info[32:]) != 1 {
			t.Fatal("wrong SEGV_PKUERR record")
		}
		for _, tc := range []struct{ pc, ecx, edx uint64 }{{0, 1, 0}, {0, 0, 1}, {3, 1, 0}} {
			p.X86.RIP, p.X86.R[1], p.X86.R[2] = tc.pc, tc.ecx, tc.edx
			if err := p.X86.Step(p.Space); err != x86.ErrProtection || p.X86.RIP != tc.pc || p.X86.PKRU != 4 {
				t.Fatalf("invalid PKRU operands were not rejected %+v", tc)
			}
		}
		p.X86.RIP, p.X86.R[1], p.X86.R[0] = 0, 0, 0
		if err := p.X86.Step(p.Space); err != nil || !p.Put64(4096, 123) {
			t.Fatal("WRPKRU did not retire stale translations")
		}
		if !p.Write(8, []byte{0x0f, 0xa2}) {
			t.Fatal("CPUID code")
		}
		p.X86.RIP, p.X86.R[0], p.X86.R[1] = 8, 7, 0
		if err := p.X86.Step(p.Space); err != nil || p.X86.R[1]&0x18 != 0x18 {
			t.Fatal("CPUID did not expose PKU and OSPKE")
		}
	}
}

func TestPKeyExecuteOnly(t *testing.T) {
	p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1, Interpret: true}).tasks[1]
	checkCall(t, p, 1, 289, 0, 0)
	checkCall(t, p, 8192, 222, 8192, 4096, 4, 0x32, ^uint64(0))
	checkCall(t, p, 3, 289, 0, 0)
	if p.ExecuteKey != 2 || p.ProtectionKeys[8192] != 2 || p.X86.PKRU>>4&3 != 1 {
		t.Fatal("plain PROT_EXEC failed to reserve an access-disabled key")
	}
	checkCall(t, p, -22, 288, 8192, 4096, 1, 2)
	checkCall(t, p, -22, 290, 2)
	checkCall(t, p, 0, 226, 8192, 4096, 1)
	if p.ProtectionKeys[8192] != 0 || p.Pointer(8192, 1, false) == 0 {
		t.Fatal("mprotect did not release the mapping's implicit key")
	}
	checkCall(t, p, 0, 226, 8192, 4096, 4)
	if p.Pointer(8192, 1, false) != 0 {
		t.Fatal("plain PROT_EXEC allowed data access")
	}
	if _, ok := p.FetchByte(8192); !ok {
		t.Fatal("PKRU prevented instruction fetch")
	}
	r := restoreIPC(t, p).tasks[1]
	r.prepareTick()
	checkCall(t, r, -22, 290, 2)
	checkCall(t, r, 0, 288, 8192, 4096, 4, 1)
	view := r.View()
	if r.Pointer(8192, 1, false) == 0 || view.Pointer(8192, 1, false) == 0 {
		t.Fatal("explicit pkey_mprotect must honor user PKRU for data access")
	}
	r.X86.PKRU &^= 3 << 4
	checkCall(t, r, 0, 226, 8192, 4096, 4)
	if r.X86.PKRU>>4&3 != 1 || r.Pointer(8192, 1, false) != 0 {
		t.Fatal("plain mprotect failed to rearm execute-only PKRU")
	}
}

func TestPKeySignalStack(t *testing.T) {
	p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1, Interpret: true}).tasks[1]
	c := p.X86
	c.R[4], c.RIP, c.MXCSR = 8192, 217, 0x1f80
	c.XMM[7][2] = 42
	p.syncX86()
	checkCall(t, p, 1, 289, 0, 2)
	checkCall(t, p, 0, 288, 4096, 4096, 3, 1)
	before := c.PKRU
	if p.Put64(8000, 1) {
		t.Fatal("interrupted thread can write the signal stack")
	}
	p.deliverX86(10, signalInfo{}, [4]uint64{123, 0x4000004, 4321}, 8192)
	if p.Exited || c.PKRU != initialPKRU || c.XMM[7][2] != 0 || p.Pointer(c.R[4], 8, false) != 0 {
		t.Fatal("signal entry did not restore default FPU and PKRU state")
	}
	// The handler grants itself access before inspecting the saved state.
	c.PKRU = 0
	p.UseKeyRights(0)
	uc := c.R[2]
	fp := p.Uint64(uc + 224)
	if p.Uint64(uc) != 7 || fp&63 != 0 || fp+signalXStateSize > 8192-128 || p.Uint64(fp+512) != x86.XStateMask || uint32(p.Uint64(fp+x86.XStateSize-8)) != before {
		t.Fatal("wrong PKRU or frame layout")
	}
	if !p.Put32(fp+x86.XStateSize-8, 4) {
		t.Fatal("cannot edit PKRU in ucontext")
	}
	c.R[4] += 8
	if p.sigreturnX86() != resume || p.Exited || c.PKRU != 4 || p.Pointer(4096, 8, false) != 0 || c.XMM[7][2] != 42 || c.RIP != 217 {
		t.Fatal("rt_sigreturn lost saved state or permission change")
	}
}
