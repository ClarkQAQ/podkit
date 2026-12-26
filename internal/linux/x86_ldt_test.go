package linux

import (
	"debug/elf"
	"testing"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestX86ModifyLDT(t *testing.T) {
	k := cpuGroup(t, Options{Platform: "linux/amd64", Interpret: true})
	p := k.tasks[1]
	const ptr = 0x1000
	const dst = 0x1100
	// Linux returns a zero-extended 32-bit errno in RAX.
	checkX86SystemCall(t, p, 0, 154, 0, 0xffff, 128)
	checkX86SystemCall(t, p, 0xffffffda, 154, 3, ptr, 16)
	checkX86SystemCall(t, p, 0xffffffea, 154, 1, 0xffff, 15)
	checkX86SystemCall(t, p, 0xfffffff2, 154, 1, 0xffff, 16)
	p.Put64(dst+120, ^uint64(0))
	p.Put64(dst+128, 0x123)
	checkX86SystemCall(t, p, 128, 154, 2, dst, ^uint64(0))
	if p.Uint64(dst+120) != 0 || p.Uint64(dst+128) != 0x123 {
		t.Fatal("wrong default LDT length")
	}
	p.words(ptr, 8192, 0)
	checkX86SystemCall(t, p, 0xffffffea, 154, 0x11, ptr, 16)
	p.words(ptr, 0, 6<<32)
	checkX86SystemCall(t, p, 0xffffffea, 154, 0x11, ptr, 16)
	p.words(ptr, 0, 0x26<<32)
	checkX86SystemCall(t, p, 0xffffffea, 154, 1, ptr, 16)
	checkX86SystemCall(t, p, 0, 154, 0x11, ptr, 16)
	p.words(ptr, 0x1234567800000001, 0xd1000abcde)
	checkX86SystemCall(t, p, 0, 154, 0x11, ptr, 16)
	p.Put64(dst+16, ^uint64(0))
	checkX86SystemCall(t, k.tasks[2], 24, 154, 0, dst, 24)
	if p.Uint64(dst) != 0x00007f0000000000 || p.Uint64(dst+8) != 0x12daf3345678bcde || p.Uint64(dst+16) != 0 {
		t.Fatalf("bad LDT descriptors %x", p.LDT)
	}
	checkX86SystemCall(t, p, 0, 154, 1, ptr, 16)
	checkX86SystemCall(t, p, 16, 154, 0, dst, 16)
	if p.Uint64(dst+8) != 0x12caf3345678bcde {
		t.Fatal("old mode failed to clear AVL")
	}
	p.words(ptr, 1, 0x2800000000)
	checkX86SystemCall(t, p, 0, 154, 0x11, ptr, 16)
	checkX86SystemCall(t, p, 0xfffffff2, 154, 0, 0xffff, 16)
	checkX86SystemCall(t, p, 16, 154, 0, dst, 16)
	if p.Uint64(dst+8) != 0 {
		t.Fatal("descriptor not cleared")
	}
	if !p.Map(0x10000, 65536, 3, false) {
		t.Fatal("map")
	}
	p.words(ptr, 8191, 0x10000ffff)
	checkX86SystemCall(t, p, 0, 154, 0x11, ptr, 16)
	checkX86SystemCall(t, p, 65536, 154, 0, 0x10000, ^uint64(0))
	if p.Uint64(0x1fff8) != 0x0040f3000000ffff {
		t.Fatal("last descriptor missing")
	}
}

func TestX86LDTLifetime(t *testing.T) {
	k := cpuGroup(t, Options{Platform: "linux/amd64", Interpret: true})
	p, peer := k.tasks[1], k.tasks[2]
	p.Stopped, peer.Stopped = true, true
	p.words(0x1000, 0, 0x10000ffff)
	checkX86SystemCall(t, p, 0, 154, 0x11, 0x1000, 16)
	checkCall(t, p, 3, 220, 17)
	child := k.tasks[3]
	child.words(0x1000, 0, 0)
	checkX86SystemCall(t, child, 0, 154, 1, 0x1000, 16)
	checkX86SystemCall(t, child, 8, 154, 0, 0x1100, 8)
	checkX86SystemCall(t, peer, 8, 154, 0, 0x1100, 8)
	if child.Uint64(0x1100) != 0 || peer.Uint64(0x1100) == 0 {
		t.Fatal("fork shared descriptor write")
	}
	shared := shm.New(k.FS)
	defer shared.Close()
	image, err := k.Snapshot(t.Context(), shared, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReadImage(image, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := New(t.Context(), vfs.New(), Options{Platform: "linux/amd64", Interpret: true})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Restore(state); err != nil {
		t.Fatal(err)
	}
	restored.mu.Lock()
	defer restored.mu.Unlock()
	first, second := restored.tasks[p.ID], restored.tasks[peer.ID]
	checkX86SystemCall(t, first, 8, 154, 0, 0x1100, 8)
	if first.Uint64(0x1100) == 0 || le.Uint64(restored.tasks[child.ID].LDT) != 0 {
		t.Fatal("snapshot lost per-address-space LDT")
	}
	first.words(0x1000, 0, 0)
	checkX86SystemCall(t, first, 0, 154, 1, 0x1000, 16)
	checkX86SystemCall(t, second, 8, 154, 0, 0x1100, 8)
	if second.Uint64(0x1100) != 0 {
		t.Fatal("restored threads no longer share their LDT")
	}
	if p.exec("/missing", nil, nil) == nil || len(p.LDT) != 8 {
		t.Fatal("failed exec lost LDT")
	}
	exe := staticELF(t, []uint32{0})
	le.PutUint16(exe[18:], uint16(elf.EM_X86_64))
	if err := k.FS.WriteFile("/new", exe, 0755); err != nil {
		t.Fatal(err)
	}
	if err := p.exec("/new", nil, nil); err != nil {
		t.Fatal(err)
	}
	if p.LDT != nil || len(peer.LDT) != 8 {
		t.Fatal("exec did not detach LDT")
	}
}
