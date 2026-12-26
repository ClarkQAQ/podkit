package linux

import "testing"

func TestAccessAndChmodAtEmptyPath(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp/file\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, p, 1, 56, atCWD, 0x1000, 0x200000)
	checkCall(t, p, 0, 35, atCWD, 0x1000)
	for _, num := range []uint64{439, 452} {
		checkCall(t, p, -22, num, 0, 0, 0, atEmptyPath|1)
		checkCall(t, p, -14, num, 0, 0, 0, atEmptyPath)
		checkCall(t, p, -2, num, 0, 0x1100, 0, 0)
		checkCall(t, p, -9, num, 2, 0x1100, 0, atEmptyPath)
	}
	checkCall(t, p, -22, 439, 0, 0x1100, 8, atEmptyPath)
	checkCall(t, p, -13, 439, 0, 0x1100, 1, atEmptyPath)
	checkCall(t, p, 0, 452, 1, 0x1100, 0740, atEmptyPath)
	checkCall(t, p, -22, 452, 0, 0x1100, 0600, atEmptyPath|1)
	checkCall(t, p, 0, 439, 0, 0x1100, 1, atEmptyPath)
	if mode := p.fds[0].info().Mode & 0777; mode != 0740 {
		t.Fatalf("unlinked file mode = %o", mode)
	}
	p.UID = 1
	checkCall(t, p, 0, 439, 0, 0x1100, 4, atEmptyPath)
	checkCall(t, p, -13, 439, 0, 0x1100, 2, atEmptyPath)
	p.FSUID = new(uint32)
	checkCall(t, p, 0, 439, 0, 0x1100, 2, atEmptyPath|atEAccess)
}

func TestAttributeABISizes(t *testing.T) {
	p := notificationTask(t)
	if fd := p.open("/tmp/file", 0x42, 0600); fd != 0 {
		t.Fatal(fd)
	}
	for _, num := range []uint64{468, 469} {
		checkCall(t, p, -22, num, 0, 0, 0, 4097, 1)
		checkCall(t, p, -7, num, 0, 0, 0, 4097, atEmptyPath)
		checkCall(t, p, -22, num, 0, 0, 0, 23, atEmptyPath)
		checkCall(t, p, -9, num, 1, 0, 0x1100, 24, atEmptyPath)
	}
	checkCall(t, p, -14, 469, 1, 0, 0, 24, atEmptyPath)
	p.words(0x1100, 4, 0, 0)
	checkCall(t, p, -22, 469, 1, 0, 0x1100, 24, atEmptyPath)
	p.words(0x1100, 0x82, 0, 0, 1)
	checkCall(t, p, -7, 469, 0, 0, 0x1100, 32, atEmptyPath)
	checkCall(t, p, 0, 469, 0, 0, 0x1100, 24, atEmptyPath)
	checkCall(t, p, 0, 468, 0, 0, 0x1100, 32, atEmptyPath)
	if p.Uint64(0x1100) != 0x80 || p.Uint64(0x1118) != 0 {
		t.Fatal("read-only flags or extension bytes not cleared")
	}
}

func TestXattrAtFileDescriptor(t *testing.T) {
	p := notificationTask(t)
	if fd := p.open("/tmp/file", 0x42, 0600); fd != 0 {
		t.Fatal(fd)
	}
	p.Write(0x1100, []byte("user.key\x00"))
	p.words(0x1200, 0x1300, 3)
	p.Put32(0x1300, 0x620061)
	checkCall(t, p, -22, 463, 0, 0, atEmptyPath, 0x1100, 0x1200, 15)
	checkCall(t, p, 0, 463, 0, 0, atEmptyPath, 0x1100, 0x1200, 16)
	p.Put32(0x1300, 0)
	checkCall(t, p, -14, 464, 0, 0, 0, 0x1100, 0x1200, 16)
	checkCall(t, p, 3, 464, 0, 0, atEmptyPath, 0x1100, 0x1200, 16)
	if p.Uint64(0x1300) != 0x620061 {
		t.Fatal("binary xattr changed")
	}
	checkCall(t, p, 9, 465, 0, 0, atEmptyPath, 0, 0)
	checkCall(t, p, 0, 466, 0, 0x1400, atEmptyPath, 0x1100)
	checkCall(t, p, -61, 10, 0, 0x1100, 0x1300, 3)
}

func TestMountAndNamespaceQueryValidation(t *testing.T) {
	p := notificationTask(t)
	for _, num := range []uint64{458, 470} {
		checkCall(t, p, -22, num, 0, 0, 1_000_001, 2)
		checkCall(t, p, -75, num, 0, 0, 1_000_001, 0)
		checkCall(t, p, -14, num, 0, 0, 1_000_000, 0)
	}
	checkCall(t, p, -22, 457, 0, 0, 0, 2)
	p.words(0x1100, 32, 0, 1, 0)
	checkCall(t, p, -95, 470, 0x1100, 0x1200, 1, 0)
	p.Put64(0x1110, 1<<32|cloneMount)
	checkCall(t, p, 1, 470, 0x1100, 0x1200, 1, 0)
}

func TestOwnershipAndTimestampPaths(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp/meta\x00"))
	checkCall(t, p, -1, 33, atCWD, 0x1000, 0040000)
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, p, -22, 54, 0, 0x1100, 0, 0, 1)
	checkCall(t, p, -2, 54, 0, 0x1100, 0, 0, 0)
	checkCall(t, p, 0, 54, 0, 0x1100, 0, 0, atEmptyPath)
	checkCall(t, p, -14, 88, 0, 0, 0x5000)
	checkCall(t, p, -22, 88, 0, 0, 0, atEmptyPath)
	p.words(0x1200, 12345, 6789, 98765, 4321)
	checkCall(t, p, 0, 88, 0, 0, 0x1200)
	p.Put64(0x1208, 1_000_000_000)
	checkCall(t, p, -22, 88, atCWD, 0x1000, 0x1200)
	if s := p.fds[0].info(); s.Atime != 12345000006789 || s.Mtime != 98765000004321 {
		t.Fatalf("invalid nanoseconds changed timestamps: %d %d", s.Atime, s.Mtime)
	}
	p.Put64(0x1208, 0x3ffffffe)
	p.Put64(0x1218, 0x3ffffffe)
	checkCall(t, p, 0, 88, atCWD, 0x1100, 0x1200, 1)
}

func TestMountPathBeforeCapabilities(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/missing\x00"))
	p.Write(0x1100, []byte("/tmp\x00"))
	p.Write(0x1200, []byte("tmpfs\x00"))
	if err := p.FS.WriteFile("/file", nil, 0600); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1300, []byte("/file\x00"))
	checkCall(t, p, -22, 39, 0x1000, 16)
	checkCall(t, p, -2, 39, 0x1000, 0)
	checkCall(t, p, -2, 40, 0x1200, 0x1000, 0x1200)
	checkCall(t, p, -2, 41, 0x1000, 0x1100)
	checkCall(t, p, -2, 41, 0x1100, 0x1000)
	checkCall(t, p, -20, 41, 0x1300, 0x1100)
	checkCall(t, p, -1, 41, 0x1100, 0x1100)
}
