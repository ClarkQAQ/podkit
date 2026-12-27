package linux

import (
	"math"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestDirentsPages(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.Mkdir("/tmp/page", 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"abcde", "a", "z"} {
		if err := p.FS.WriteFile("/tmp/page/"+name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p.Write(0x1000, []byte("/tmp/page\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x4000)
	checkCall(t, p, 1, 23, 0)
	const buf = 0x1200
	checkEntry := func(at, next uint64, name string) {
		t.Helper()
		data := make([]byte, len(name)+1)
		if !p.Read(at+19, data) || string(data) != name+"\x00" || p.Uint64(at+8) != next {
			t.Fatalf("entry %d: got %q, next %d", next-1, data, p.Uint64(at+8))
		}
	}
	checkCall(t, p, -22, 61, 0, buf, 23)
	checkCall(t, p, 24, 61, 0, buf, 24)
	checkEntry(buf, 1, ".")
	checkCall(t, p, 48, 61, 1, buf, 48)
	checkEntry(buf, 2, "..")
	checkEntry(buf+24, 3, "a")
	checkCall(t, p, -22, 61, 0, buf, 24)
	checkCall(t, p, 32, 61, 0, buf, 32)
	checkEntry(buf, 4, "abcde")
	if err := p.FS.Rename("/tmp/page/z", "/tmp/page/b"); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 24, 61, 1, buf, 4096)
	checkEntry(buf, 5, "b")
	checkCall(t, p, 0, 61, 0, buf, 0)
	checkCall(t, p, math.MaxInt64, 62, 0, math.MaxInt64, 0)
	checkCall(t, p, 0, 61, 0, buf, math.MaxUint64)
	checkCall(t, p, 2, 62, 0, 2, 0)
	checkCall(t, p, 80, 61, 0, buf, 4096)
	checkEntry(buf, 3, "a")
	checkEntry(buf+24, 4, "abcde")
	checkEntry(buf+56, 5, "b")
}

func TestDirentsRenamedDirectorySnapshot(t *testing.T) {
	p := notificationTask(t)
	for _, dir := range []string{"/tmp/a", "/alias"} {
		if err := p.FS.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.FS.MountGuest(vfs.GuestMount{Type: "bind", Source: "/tmp", Target: "/alias"}); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.WriteFile("/tmp/a/x", nil, 0600); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/tmp", "/alias"}
	const buf = 0x1200
	for fd, base := range paths {
		p.Write(0x1000, []byte(base+"/a\x00"))
		checkCall(t, p, int64(fd), 56, atCWD, 0x1000, 0x4000)
		checkCall(t, p, 48, 61, uint64(fd), buf, 48)
	}
	if err := p.FS.Rename("/tmp/a", "/tmp/b"); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.Mkdir("/tmp/a", 0755); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.WriteFile("/tmp/a/y", nil, 0600); err != nil {
		t.Fatal(err)
	}
	q := restoreIPC(t, p).tasks[p.ID]
	q.Write(0x1000, []byte("x\x00"))
	for fd, base := range paths {
		checkCall(t, q, 24, 61, uint64(fd), buf, 4096)
		var name [2]byte
		if !q.Read(buf+19, name[:]) || string(name[:]) != "x\x00" || q.fds[fd].name != base+"/b" {
			t.Fatalf("restored directory %s returned %q", q.fds[fd].name, name)
		}
		checkCall(t, q, int64(fd+2), 56, uint64(fd), 0x1000, 0)
	}
}
