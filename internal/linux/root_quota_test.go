package linux

import "testing"

func TestRootQuotaSyscalls(t *testing.T) {
	p := notificationTask(t)
	limit := int64(4096)
	if err := p.fs().SetRootFSSize(&limit); err != nil {
		t.Fatal(err)
	}
	p.EffectiveCaps = 1 << capSysResource
	p.Write(0x1000, []byte("/tmp/pages\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, p, 0, 46, 0, 4*4096)
	checkCall(t, p, -28, 222, 0, 8192, 3, 1, 0, 0)
	checkCall(t, p, -28, 47, 0, 1, 0, 8192)
	checkCall(t, p, 0, 43, 0x1000, 0x1100)
	if p.Uint64(0x1110) != 1 || p.Uint64(0x1120) != 1 {
		t.Fatal("failed mmap or fallocate consumed space")
	}
	checkCall(t, p, 0, 47, 0, 1, 4096, 4096)
	checkCall(t, p, -28, 68, 0, 0x2000, 1, 0)
	checkCall(t, p, 1, 68, 0, 0x2000, 1, 4096)
	checkCall(t, p, 0, 47, 0, 3, 4096, 4096)
	addr := p.mmap(0, 4096, 3, 1, 0, 0)
	if addr < 0 {
		t.Fatal(addr)
	}
	checkCall(t, p, -28, 234, uint64(addr), 4096, 0, 1, 0)
	if !p.Put64(uint64(addr), 123) {
		t.Fatal("original mapping lost after remap failure")
	}
	checkCall(t, p, 8, 67, 0, 0x2000, 8, 0)
	if p.Uint64(0x2000) != 123 {
		t.Fatal("shared mapping was not preserved")
	}
	checkCall(t, p, 0, 44, 0, 0x1100)
	if p.Uint64(0x1118) != 0 || p.Uint64(0x1120) != 0 {
		t.Fatal("fstatfs did not see mapped page")
	}
}

func TestRootQuotaMappingLifetime(t *testing.T) {
	p := notificationTask(t)
	limit := int64(4096)
	if err := p.fs().SetRootFSSize(&limit); err != nil {
		t.Fatal(err)
	}
	if err := p.fs().WriteFile("/tmp/pages", []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	fd := uint64(p.open("/tmp/pages", 2, 0))
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 1, fd, 0)
	checkCall(t, p, 0, 57, fd)
	if err := p.fs().Remove("/tmp/pages", false); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 0, 234, 0x6000, 4096, 0, 0, 0)
	p = restoreIPC(t, p).tasks[p.ID]
	checkCall(t, p, 0x8000, 216, 0x6000, 0, 4096, 3, 0x8000)
	checkCall(t, p, 0, 215, 0x6000, 4096)
	if _, free := p.fs().RootBlocks(); free != 0 {
		t.Fatal("alias did not retain the unlinked inode")
	}
	child := p.Space.Fork()
	checkCall(t, p, 0, 215, 0x8000, 4096)
	if _, free := p.fs().RootBlocks(); free != 0 {
		t.Fatal("fork did not retain the unlinked inode")
	}
	child.Release()
	if _, free := p.fs().RootBlocks(); free != 1 {
		t.Fatal("last unmap did not release the unlinked inode")
	}
}

func TestRootQuotaDiscardsUnrestoredHandles(t *testing.T) {
	p := notificationTask(t)
	limit := int64(8192)
	if err := p.fs().SetRootFSSize(&limit); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"/tmp/guest", "/tmp/sdk"} {
		if err := p.fs().WriteFile(name, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fd := uint64(p.open("/tmp/guest", 2, 0))
	external, err := p.fs().Open("/tmp/sdk", 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer external.Close()
	for _, name := range []string{"/tmp/guest", "/tmp/sdk"} {
		if err := p.fs().Remove(name, false); err != nil {
			t.Fatal(err)
		}
	}
	p = restoreIPC(t, p).tasks[p.ID]
	if _, free := p.fs().RootBlocks(); free != 1 {
		t.Fatalf("restored with %d free blocks, want 1", free)
	}
	checkCall(t, p, 0, 57, fd)
	if _, free := p.fs().RootBlocks(); free != 2 {
		t.Fatal("closing guest descriptor did not release quota")
	}
}

func TestRootQuotaTruncatedOrphanRestore(t *testing.T) {
	p := notificationTask(t)
	if err := p.fs().SetRootFSSize(new(int64(4096))); err != nil {
		t.Fatal(err)
	}
	fd := uint64(p.open("/tmp/pages", 0x42, 0600))
	checkCall(t, p, 0, 46, fd, 4096)
	checkCall(t, p, 0x6000, 222, 0x6000, 4096, 3, 1, fd, 0)
	if err := p.fs().Remove("/tmp/pages", false); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 0, 46, fd, 0)
	p = restoreIPC(t, p).tasks[p.ID]
	checkCall(t, p, 0, 46, fd, 4096)
	checkCall(t, p, 0, 57, fd)
	if _, free := p.fs().RootBlocks(); free != 0 {
		t.Fatal("restored mapping lost its charge after regrowth and close")
	}
	checkCall(t, p, 0, 215, 0x6000, 4096)
	if _, free := p.fs().RootBlocks(); free != 1 {
		t.Fatal("unmapping the last page did not release its charge")
	}
}

func TestRootQuotaPartialUnmap(t *testing.T) {
	p := notificationTask(t)
	if err := p.fs().SetRootFSSize(new(int64(8192))); err != nil {
		t.Fatal(err)
	}
	fd := uint64(p.open("/tmp/pages", 0x42, 0600))
	checkCall(t, p, 0, 46, fd, 8192)
	checkCall(t, p, 0x6000, 222, 0x6000, 8192, 3, 1, fd, 0)
	checkCall(t, p, 0x8000, 222, 0x8000, 4096, 3, 1, fd, 4096)
	checkCall(t, p, 0, 215, 0x7000, 4096)
	checkCall(t, p, 0, 47, fd, 3, 4096, 4096)
	if _, free := p.fs().RootBlocks(); free != 0 {
		t.Fatal("second mapping should retain the page")
	}
	checkCall(t, p, 0, 215, 0x8000, 4096)
	checkCall(t, p, 0, 47, fd, 3, 4096, 4096)
	if _, free := p.fs().RootBlocks(); free != 1 {
		t.Fatal("first page mapping prevented release of the second page")
	}
	checkCall(t, p, 0, 46, fd, 4096)
	checkCall(t, p, 0, 46, fd, 8192)
	if _, free := p.fs().RootBlocks(); free != 1 {
		t.Fatal("sparse regrowth charged the unmapped page")
	}
}

func TestRootQuotaMappingAcrossEOF(t *testing.T) {
	p := notificationTask(t)
	if err := p.fs().SetRootFSSize(new(int64(8192))); err != nil {
		t.Fatal(err)
	}
	fd := uint64(p.open("/tmp/pages", 0x42, 0600))
	checkCall(t, p, 0, 46, fd, 8192)
	checkCall(t, p, 0x6000, 222, 0x6000, 8192, 3, 1, fd, 0)
	checkCall(t, p, 0, 46, fd, 4096)
	checkCall(t, p, 0x8000, 222, 0x8000, 8192, 3, 1, fd, 0)
	checkCall(t, p, 0, 215, 0x6000, 16384)
	checkCall(t, p, 0, 46, fd, 8192)
	if _, free := p.fs().RootBlocks(); free != 1 {
		t.Fatal("mapping past EOF retained an unrelated page")
	}
}
