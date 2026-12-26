package linux

import "testing"

const failFD = uint64(1<<32 - 10004)

func checkWorkingDirectory(t *testing.T, p *task, want string) {
	t.Helper()
	checkCall(t, p, int64(len(want)+1), 17, 0x3000, 256)
	if got, ok := p.String(0x3000); !ok || got != want {
		t.Fatalf("getcwd=%q, want %q", got, want)
	}
}

func TestFchrootDirectory(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysChroot
	if err := p.FS.MkdirAll("/box/sub", 0755); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.WriteFile("/box/inside", nil, 0644); err != nil {
		t.Fatal(err)
	}
	if p.open("/", 0x204000, 0) != 0 || p.open("/box", 0x204000, 0) != 1 || p.open("/box/sub", 0, 0) != 2 {
		t.Fatal("open directory")
	}
	if err := p.FS.Rename("/box", "/moved"); err != nil {
		t.Fatal(err)
	}
	q := ipcPeer(p)
	p.FSGroup, q.FSGroup = 2, 2
	checkCall(t, p, 0, 472, 1, 0)
	if p.Root != "/moved" || q.Root != p.Root {
		t.Fatalf("root=%q shared root=%q", p.Root, q.Root)
	}
	checkWorkingDirectory(t, p, "(unreachable)/")
	p.Write(0x1000, []byte("/inside\x00"))
	p.Write(0x1100, []byte("moved/inside\x00"))
	checkCall(t, p, 3, 56, atCWD, 0x1000, 0)
	checkCall(t, p, 4, 56, atCWD, 0x1100, 0)
	checkCall(t, p, 0, 50, 2)
	checkWorkingDirectory(t, q, "/sub")
	checkCall(t, p, 0, 472, 0, 0)
	checkWorkingDirectory(t, p, "/moved/sub")
	if q.Root != "" || q.Dir != p.Dir {
		t.Fatal("CLONE_FS state not propagated")
	}
}

func TestFchrootErrors(t *testing.T) {
	p := notificationTask(t)
	if p.open("/tmp", 0x204000, 0) != 0 || p.open("/tmp/file", 0x42, 0600) != 1 {
		t.Fatal("open")
	}
	checkCall(t, p, -22, 472, 40, 1)
	checkCall(t, p, -9, 472, 40, 0)
	checkCall(t, p, -20, 472, 1, 0)
	checkCall(t, p, 2, 19, 0, 0)
	checkCall(t, p, -20, 472, 2, 0)
	checkCall(t, p, 0, 52, 0, 0710)
	checkCall(t, p, 0, 55, 0, 0, 123)
	p.UID, p.GID = 101, 101
	checkCall(t, p, -13, 472, 0, 0)
	p.Groups = []uint32{123}
	checkCall(t, p, -1, 472, 0, 0)
	if p.Root != "" {
		t.Fatal("failed fchroot changed root")
	}
}

func TestFailFSRoot(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysChroot
	if p.open("/", 0x204000, 0) != 0 {
		t.Fatal("open root")
	}
	p.Write(0x1000, []byte("/\x00"))
	p.Write(0x1100, []byte("/tmp\x00"))
	p.Write(0x1200, []byte("tmp\x00"))
	p.Write(0x1300, []byte("/missing\x00"))
	checkCall(t, p, 0, 472, failFD, 0)
	checkWorkingDirectory(t, p, "(unreachable)/")
	checkCall(t, p, -95, 56, atCWD, 0x1000, 0x200000)
	checkCall(t, p, -95, 56, atCWD, 0x1100, 0)
	checkCall(t, p, -95, 49, 0x1000)
	checkCall(t, p, -95, 43, 0x1000, 0x2000)
	checkCall(t, p, -95, 79, atCWD, 0x1000, 0x2000)
	checkCall(t, p, -95, 34, atCWD, 0x1300, 0755)
	checkCall(t, p, 1, 56, atCWD, 0x1200, 0)
	checkCall(t, p, 0, 50, ^uint64(10003))
	checkWorkingDirectory(t, p, "/")
	checkCall(t, p, -95, 56, atCWD, 0x1200, 0)
	checkCall(t, p, 2, 56, 0, 0x1200, 0)
	p.words(0x2000, 0, 0, 16) // RESOLVE_IN_ROOT
	checkCall(t, p, 3, 437, 0, 0x1100, 0x2000, 24)
	checkCall(t, p, 0, 472, 0, 0)
	checkWorkingDirectory(t, p, "(unreachable)/")
	checkCall(t, p, -95, 56, atCWD, 0x1200, 0)
	checkCall(t, p, 0, 49, 0x1100)
	checkWorkingDirectory(t, p, "/tmp")
}

func TestFchrootNoNewPrivileges(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	p.FSGroup, q.FSGroup = 4, 4
	p.UID = 101
	checkCall(t, p, -1, 472, failFD, 0)
	checkCall(t, p, 0, 167, 38, 1)
	checkCall(t, p, -22, 472, failFD, 0)
	checkCall(t, p, 0, 97, 0x200) // unshare(CLONE_FS)
	checkCall(t, p, 0, 472, failFD, 0)
	if q.Root != "" {
		t.Fatal("changed an unshared root")
	}
	checkCall(t, p, -1, 472, failFD, 0)
	q.Root, q.UID, q.NoNewPrivs = "/tmp", 101, true
	checkCall(t, q, -1, 472, failFD, 0)
}
