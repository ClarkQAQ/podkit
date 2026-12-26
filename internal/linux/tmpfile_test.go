package linux

import "testing"

func TestTmpfileLinkAt(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	p.Write(0x1100, []byte(".\x00"))
	p.Write(0x1200, []byte("/proc/self/fd/1\x00"))
	p.Write(0x1300, []byte("index.tmp\x00"))
	p.Write(0x1400, []byte("index\x00"))
	p.Write(0x1500, []byte("data"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x4000)
	checkCall(t, p, 1, 56, 0, 0x1100, 0x404002|cloexec, 0644)
	checkCall(t, p, 4, 64, 1, 0x1500, 4)
	info := p.fds[1].info()
	if info.Nlink != 0 || !p.clo[1] {
		t.Fatalf("unpublished file: %+v", info)
	}
	if entries, err := p.fds[0].node.ReadDir(); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected directory entries: %v, %v", entries, err)
	}

	// apk writes an anonymous file, links it through procfs, then renames it.
	checkCall(t, p, -17, 37, atCWD, 0x1200, 0, 0x1100, 0x400)
	checkCall(t, p, 0, 37, atCWD, 0x1200, 0, 0x1300, 0x400)
	checkCall(t, p, 0, 38, 0, 0x1300, 0, 0x1400)
	n, err := p.FS.Lookup("/tmp/index", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Stat(); got.Ino != info.Ino || got.Nlink != 1 {
		t.Fatalf("linked inode: %+v, original: %+v", got, info)
	}
	checkCall(t, p, 0, 57, 1)
	if data, err := p.FS.ReadFile("/tmp/index"); err != nil || string(data) != "data" {
		t.Fatalf("published content = %q, %v", data, err)
	}
}

func TestTmpfileEmptyPath(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	p.Write(0x1200, []byte("/tmp/index\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x404002, 0600)
	checkCall(t, p, 1, 56, atCWD, 0x1000, 0x404002|0x80, 0600)
	p = restoreIPC(t, p).tasks[p.ID]
	checkCall(t, p, -2, 37, 1, 0x1100, atCWD, 0x1200, atEmptyPath)
	checkCall(t, p, 0, 37, 0, 0x1100, atCWD, 0x1200, atEmptyPath)
	checkCall(t, p, 0, 35, atCWD, 0x1200)
	checkCall(t, p, -2, 37, 0, 0x1100, atCWD, 0x1200, atEmptyPath)
}

func TestTmpfileHostMount(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.Mount(t.TempDir(), "/mount", false); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1000, []byte("/mount\x00"))
	checkCall(t, p, -95, 56, atCWD, 0x1000, 0x404002, 0600)
	p.Write(0x1100, []byte("/tmp\x00"))
	p.Write(0x1200, []byte("/mount/index\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1100, 0x404002, 0600)
	checkCall(t, p, -18, 37, 0, 0x1300, atCWD, 0x1200, atEmptyPath)
}

func TestTmpfileLandlock(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1400, []byte("/tmp\x00"))
	p.Write(0x1500, []byte("/tmp/index\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1400, 0x404002, 0600)
	rules := llCreate(t, p, llMakeReg, 0, 0)
	checkCall(t, p, 0, 446, rules, llNoNewPrivs)
	checkCall(t, p, -13, 56, atCWD, 0x1400, 0x404002, 0600)
	checkCall(t, p, -13, 37, 0, 0x1600, atCWD, 0x1500, atEmptyPath)
}
