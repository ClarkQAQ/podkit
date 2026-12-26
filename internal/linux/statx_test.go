package linux

import "testing"

func TestStatxMountID(t *testing.T) {
	const path, empty, out = 0x1000, 0x1100, 0x1200
	const mountID, uniqueID = 0x1000, 0x4000
	p := notificationTask(t)
	p.Write(path, []byte("/\x00"))
	checkCall(t, p, 0, 56, atCWD, path, 0x290000)
	checkCall(t, p, 0, 291, 0, empty, atEmptyPath, 0x5109, out)
	if mask, id := p.Uint64(out)&0xffffffff, p.Uint64(out+144); mask&(mountID|uniqueID) != uniqueID || id != 1 {
		t.Fatalf("statx on O_PATH root fd: mask=%#x mnt_id=%d", mask, id)
	}
	p.Write(path, []byte("/proc/self/status\x00"))
	checkCall(t, p, 0, 291, atCWD, path, 0, mountID, out)
	if mask, id := p.Uint64(out)&0xffffffff, p.Uint64(out+144); mask&(mountID|uniqueID) != mountID || id != 2 {
		t.Fatalf("statx on procfs: mask=%#x mnt_id=%d", mask, id)
	}
	p.Write(path, []byte("/proc/self/fd/0\x00"))
	checkCall(t, p, 0, 291, atCWD, path, 0, uniqueID, out)
	if id := p.Uint64(out + 144); id != 1 {
		t.Fatalf("statx on a followed fd link returned mount %d", id)
	}
	checkCall(t, p, 0, 291, atCWD, path, atNoFollow, uniqueID, out)
	if id := p.Uint64(out + 144); id != 2 {
		t.Fatalf("statx on the fd link itself returned mount %d", id)
	}
}

func TestStatxMountNamespace(t *testing.T) {
	const path, kind, out = 0x1000, 0x1100, 0x1200
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysAdmin
	if err := p.fs().Mkdir("/tmp/statx", 0755); err != nil {
		t.Fatal(err)
	}
	p.Write(path, []byte("/tmp/statx\x00"))
	p.Write(kind, []byte("tmpfs\x00"))
	checkCall(t, p, 0, 56, atCWD, path, 0x290000)
	p.newMountNS()
	checkCall(t, p, 1, 56, atCWD, path, 0x290000)
	checkCall(t, p, 0, 40, kind, path, kind)
	checkCall(t, p, 0, 291, atCWD, path, 0, 0x4000, out)
	id := p.Uint64(out + 144)
	if id != mountFor(p.mountTable(), "/tmp/statx").ID || id == 1 {
		t.Fatalf("statx on tmpfs returned mount %d", id)
	}
	for _, fd := range []uint64{0, 1} {
		checkCall(t, p, 0, 291, fd, 0, atEmptyPath, 0x4000, out)
		if got := p.Uint64(out + 144); got != 1 {
			t.Fatalf("statx on fd %d opened before overmount returned mount %d", fd, got)
		}
	}
	checkCall(t, p, 2, 56, atCWD, path, 0x290000)
	checkCall(t, p, 0, 39, path, 2)
	checkCall(t, p, 0, 291, 2, 0, atEmptyPath, 0x4000, out)
	if got := p.Uint64(out + 144); got != id {
		t.Fatalf("statx on detached tmpfs fd returned mount %d, want %d", got, id)
	}
}

func TestStatxDroppedMountView(t *testing.T) {
	p := notificationTask(t)
	p.newMountNS()
	p.Write(0x1000, []byte("/\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x290000)
	old := p.MntNS
	p.MntNS = 0
	p.FS.DropView(old)
	checkCall(t, p, 0, 291, 0, 0, atEmptyPath, 0x4000, 0x1200)
	if got := p.Uint64(0x1200 + 144); got != 1 {
		t.Fatalf("statx on fd from dropped mount view returned mount %d", got)
	}
}
