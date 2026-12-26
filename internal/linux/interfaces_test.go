package linux

import (
	"strings"
	"testing"
	"time"
)

func TestResourceLimits(t *testing.T) {
	p := notificationTask(t)
	p.words(0x1100, 3, 8)
	checkCall(t, p, 0, 261, 0, 1, 0x1100, 0x1200)
	if p.Uint64(0x1200) != ^uint64(0) {
		t.Fatal("bad original size limit")
	}
	checkCall(t, p, 0, 279, 0, 0)
	checkCall(t, p, 3, 64, 0, 0x1100, 8)
	checkCall(t, p, -27, 64, 0, 0x1100, 1)
	checkCall(t, p, -27, 46, 0, 4)
	if p.Pending&(1<<24) == 0 {
		t.Fatal("missing SIGXFSZ")
	}
	p.words(0x1100, 1, 2)
	checkCall(t, p, 0, 164, 0, 0x1100)
	p.CPUTime = time.Second
	p.checkCPULimit()
	if p.Pending&(1<<23) == 0 {
		t.Fatal("missing SIGXCPU")
	}
	entry, ok := p.lookupProc("/proc/self/limits")
	if !ok || !strings.Contains(string(entry.data()), "Max file size             3") {
		t.Fatal("missing /proc limits")
	}
}

func TestOpenat2AndChroot(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysChroot
	p.Write(0x1000, []byte("/jail\x00"))
	checkCall(t, p, 0, 34, atCWD, 0x1000, 0755)
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x204000)
	p.Write(0x1100, []byte("/target\x00"))
	p.Write(0x1200, []byte("link\x00"))
	checkCall(t, p, 0, 36, 0x1100, 0, 0x1200)
	p.words(0x1300, 0x42, 0600, 16)
	checkCall(t, p, 1, 437, 0, 0x1200, 0x1300, 24)
	if p.fds[1].name != "/jail/target" {
		t.Fatal(p.fds[1].name)
	}
	p.words(0x1300, 0, 0, 8)
	checkCall(t, p, -18, 437, 0, 0x1200, 0x1300, 24)
	p.Write(0x1400, []byte("../escape\x00"))
	checkCall(t, p, -18, 437, 0, 0x1400, 0x1300, 24)
	p.words(0x1300, 0, 0, 4)
	checkCall(t, p, -40, 437, 0, 0x1200, 0x1300, 24)
	checkCall(t, p, -22, 437, 0, 0x1200, 0x1300, 8)
	p.Put64(0x1318, 1)
	checkCall(t, p, -7, 437, 0, 0x1200, 0x1300, 32)
	checkCall(t, p, 0, 51, 0x1000)
	checkCall(t, p, 2, 56, atCWD, 0x1200, 0)
	checkCall(t, p, 7, 78, atCWD, 0x1200, 0x1600, 32)
	checkCall(t, p, 3, 56, atCWD, 0x1400, 0x42, 0600)
	if p.fds[2].info().Ino != p.fds[1].info().Ino || p.fds[3].name != "/jail/escape" {
		t.Fatal("chroot resolution")
	}
}

func TestInotifyQueueAndXattrs(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/\x00"))
	p.Write(0x1100, []byte("/a\x00"))
	p.Write(0x1200, []byte("/b\x00"))
	p.Write(0x1300, []byte("user.tag\x00"))
	p.Write(0x1400, []byte("data"))
	checkCall(t, p, 0, 26, nonblock)
	checkCall(t, p, 1, 27, 0, 0x1000, inCreate|inMovedFrom|inMovedTo|inAttrib)
	checkCall(t, p, 1, 56, atCWD, 0x1100, 0x42, 0600)
	checkCall(t, p, 0, 5, 0x1100, 0x1300, 0x1400, 4, 1)
	checkCall(t, p, -17, 7, 1, 0x1300, 0x1400, 4, 1)
	checkCall(t, p, 0, 38, atCWD, 0x1100, atCWD, 0x1200)
	checkCall(t, p, -22, 63, 0, 0x2000, 31)
	checkCall(t, p, 32, 63, 0, 0x2000, 32)
	if uint32(p.Uint64(0x2004)) != inCreate {
		t.Fatal("missing create")
	}
	k := restoreIPC(t, p)
	q := k.tasks[p.ID]
	checkCall(t, q, 96, 63, 0, 0x2000, 128)
	if uint32(q.Uint64(0x2004)) != inAttrib || uint32(q.Uint64(0x2024)) != inMovedFrom || uint32(q.Uint64(0x2044)) != inMovedTo || uint32(q.Uint64(0x2028)) == 0 || q.Uint64(0x2028) != q.Uint64(0x2048) {
		t.Fatal("unpaired rename")
	}
	checkCall(t, q, -11, 63, 0, 0x2000, 128)
	checkCall(t, q, 4, 8, 0x1200, 0x1300, 0x2100, 4)
	if q.Uint64(0x2100) != q.Uint64(0x1400) {
		t.Fatal("xattr lost")
	}
	checkCall(t, q, 9, 13, 1, 0x2200, 64)
	checkCall(t, q, 0, 16, 1, 0x1300)
	checkCall(t, q, -61, 10, 1, 0x1300, 0, 0)
	checkCall(t, q, 32, 63, 0, 0x2300, 32)
	if uint32(q.Uint64(0x2304)) != inAttrib {
		t.Fatal("missing IN_ATTRIB on xattr removal")
	}
	checkCall(t, q, 0, 28, 0, 1)
	checkCall(t, q, 16, 63, 0, 0x2300, 32)
}

func TestInotifyHardlinkAndPrivateMount(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp/a\x00"))
	p.Write(0x1100, []byte("/tmp/b\x00"))
	p.Write(0x1200, []byte("tmpfs\x00"))
	p.Write(0x1300, []byte("/tmp\x00"))
	checkCall(t, p, 0, 26, nonblock)
	checkCall(t, p, 1, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, p, 1, 27, 0, 0x1000, inModify)
	checkCall(t, p, 0, 37, atCWD, 0x1000, atCWD, 0x1100, 0)
	checkCall(t, p, 2, 56, atCWD, 0x1100, 2)
	checkCall(t, p, 4, 64, 2, 0x1200, 4)
	checkCall(t, p, 16, 63, 0, 0x1400, 64)
	if uint32(p.Uint64(0x1404)) != inModify {
		t.Fatal("hardlink lost event")
	}
	checkCall(t, p, 2, 27, 0, 0x1300, inCreate|inModify)
	q := ipcPeer(p)
	q.EffectiveCaps = 1 << capSysAdmin
	checkCall(t, q, 0, 97, cloneMount)
	checkCall(t, q, 0, 40, 0x1200, 0x1300, 0x1200, 0, 0)
	checkCall(t, q, 0, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, q, 4, 64, 0, 0x1200, 4)
	checkCall(t, p, -11, 63, 0, 0x1400, 64)
}

func TestPipeTransfersAndLimits(t *testing.T) {
	p := notificationTask(t)
	p.words(0x1000, 5, 10)
	checkCall(t, p, 0, 164, 7, 0x1000)
	checkCall(t, p, 0, 59, 0x1100, 0)
	checkCall(t, p, 0, 59, 0x1108, 0)
	checkCall(t, p, -24, 59, 0x1110, 0)
	checkCall(t, p, 4, 279, 0, 0)
	checkCall(t, p, -24, 23, 4)
	p.words(0x1200, 0x1300, 6)
	p.Write(0x1300, []byte("abcdef"))
	checkCall(t, p, 6, 75, 1, 0x1200, 1, 0)
	checkCall(t, p, 4, 77, 0, 3, 4, 0)
	checkCall(t, p, 4, 76, 2, 0, 4, 0, 4, 0)
	checkCall(t, p, 6, 63, 0, 0x1400, 8)
	if p.Uint64(0x1400) != p.Uint64(0x1300) {
		t.Fatal("tee consumed source")
	}
	checkCall(t, p, 0, 57, 2)
	checkCall(t, p, 2, 279, 0, 0)
	p.words(0x1500, 1, 0)
	checkCall(t, p, 3, 285, 4, 0x1500, 2, 0x1508, 5, 0)
	checkCall(t, p, 3, 67, 2, 0x1600, 8, 0)
	if p.Uint64(0x1600) != 0x646362 || p.Uint64(0x1500) != 4 || p.Uint64(0x1508) != 3 || p.fds[2].offset != 0 || p.fds[4].offset != 4 {
		t.Fatal("copy_file_range offsets")
	}
}

func TestQueuePriorityAndLifetime(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("queue\x00"))
	p.words(0x1100, 0, 2, 8, 0)
	checkCall(t, p, 0, 180, 0x1000, 0x42, 0600, 0x1100)
	checkCall(t, p, 1, 180, 0x1000, nonblock)
	checkCall(t, p, -11, 183, 1, 0x1400, 8, 0, 0)
	checkCall(t, p, -110, 183, 0, 0x1400, 8, 0, 0x1800)
	p.Write(0x1200, []byte("ab"))
	checkCall(t, p, 0, 182, 0, 0x1200, 1, 2)
	checkCall(t, p, 0, 182, 0, 0x1201, 1, 5)
	checkCall(t, p, 0, 181, 0x1000)
	checkCall(t, p, -2, 180, 0x1000, 0)
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, 1, 183, 1, 0x1400, 8, 0x1500)
	if q.Uint64(0x1400) != 'b' || q.Uint64(0x1500) != 5 {
		t.Fatal("queue priority")
	}
	checkCall(t, q, 1, 183, 0, 0x1400, 8, 0x1500)
	if q.Uint64(0x1400) != 'a' || q.Uint64(0x1500) != 2 {
		t.Fatal("unlinked queue")
	}
}

func TestClonePidFDAndRemoteIO(t *testing.T) {
	p := notificationTask(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Interpret, p.Stopped, p.next = true, true, p.ID
	p.words(0x1000, 0x1000, 0x1100, 0, 0, 17, 0, 0, 0)
	checkCall(t, p, 2, 435, 0x1000, 64)
	if p.fds[0] == nil || p.fds[0].pidfd != 2 || !p.clo[0] {
		t.Fatal("pidfd")
	}
	q := p.tasks[2]
	checkCall(t, q, 0, 19, 9, 0)
	checkCall(t, p, 1, 438, 0, 0, 0)
	checkCall(t, p, 8, 63, 1, 0x1200, 8)
	p.words(0x1300, 0x1200, 8)
	p.words(0x1400, 0x1500, 8)
	checkCall(t, p, 8, 271, 2, 0x1300, 1, 0x1400, 1, 0)
	if q.Uint64(0x1500) != 9 || p.Uint64(0x1500) != 0 {
		t.Fatal("remote write")
	}
	q.Put64(0x1500, 42)
	checkCall(t, p, 8, 270, 2, 0x1300, 1, 0x1400, 1, 0)
	if p.Uint64(0x1200) != 42 {
		t.Fatal("remote read")
	}
	checkCall(t, p, 2, 434, 2, 0)
	checkCall(t, p, 0, 424, 0, 9, 0, 0)
	if p.ready(2, 1)&1 == 0 {
		t.Fatal("pidfd not readable on exit")
	}
}

func TestNamespaceIsolation(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysAdmin
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Interpret, p.Stopped, p.next = true, true, p.ID
	p.Write(0x1000, []byte("/proc/self/ns/uts\x00"))
	p.Write(0x1100, []byte("/tmp\x00"))
	p.Write(0x1200, []byte("tmpfs\x00"))
	p.Write(0x1300, []byte("separate"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0)
	checkCall(t, p, 1, 19, 1, 0)
	checkCall(t, p, 2, 220, 0x600|17)
	q := p.tasks[2]
	checkCall(t, q, 0, 272, 1, 2, 2)
	checkCall(t, q, 0, 97, cloneMount|cloneUTS|0x400)
	checkCall(t, q, 1, 272, 1, 2, 2)
	checkCall(t, q, 0, 57, 1)
	checkCall(t, p, 8, 63, 1, 0x1400, 8)
	checkCall(t, q, 0, 49, 0x1100)
	checkCall(t, q, 0, 161, 0x1300, 8)
	if q.hostName() != "separate" || p.hostName() == q.hostName() || p.Dir != "/" {
		t.Fatal("unshare")
	}
	checkCall(t, q, 0, 40, 0x1200, 0x1100, 0x1200, 0, 0)
	if err := q.fs().WriteFile("/tmp/private", []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.fs().Lookup("/tmp/private", true); err == nil {
		t.Fatal("private mount leaked")
	}
	q.words(0x1500, 32, 0, cloneUTS, 0)
	checkCall(t, q, 2, 470, 0x1500, 0x1600, 3, 0)
	checkCall(t, q, 0, 268, 0, cloneUTS)
	if q.hostName() != p.hostName() {
		t.Fatal("setns")
	}
}

func TestNamespaceSnapshot(t *testing.T) {
	p := notificationTask(t)
	p.EffectiveCaps = 1 << capSysAdmin
	p.Write(0x1100, []byte("/tmp\x00"))
	p.Write(0x1200, []byte("tmpfs\x00"))
	checkCall(t, p, 0, 97, cloneMount|cloneUTS)
	checkCall(t, p, 0, 40, 0x1200, 0x1100, 0x1200, 0, 0)
	p.setName(true, "snapshot")
	if err := p.fs().WriteFile("/tmp/private", []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	q := restoreIPC(t, p).tasks[p.ID]
	if b, e := q.fs().ReadFile("/tmp/private"); e != nil || string(b) != "ok" || q.hostName() != "snapshot" {
		t.Fatal("namespace restore", e)
	}
	if _, e := q.FS.ReadFile("/tmp/private"); e == nil {
		t.Fatal("restore leaked mount")
	}
}

func TestFileHandlesAndAttributes(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp/source\x00"))
	p.Write(0x1100, []byte("/tmp/moved\x00"))
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0x42, 0600)
	checkCall(t, p, -75, 264, atCWD, 0x1000, 0x1200, 0x1300, 0)
	checkCall(t, p, 0, 264, atCWD, 0x1000, 0x1200, 0x1300, 0)
	checkCall(t, p, 0, 38, atCWD, 0x1000, atCWD, 0x1100)
	checkCall(t, p, -1, 265, 0, 0x1200, 0)
	p.EffectiveCaps |= 1 << capDACReadSearch
	checkCall(t, p, 1, 265, 0, 0x1200, 0)
	checkCall(t, p, 3, 68, 0, 0x1000, 3, 8192)
	checkCall(t, p, 0, 451, 1, 0x1400, 0x1500, 0)
	if p.Uint64(0x1500) != 1 {
		t.Fatal("sparse cache")
	}
	p.words(0x1600, 0x80, 0, 19)
	checkCall(t, p, 0, 469, atCWD, 0x1100, 0x1600, 24, 0)
	checkCall(t, p, 0, 468, 1, 0, 0x1700, 24, 4096)
	if p.Uint64(0x1700) != 0x80 || p.Uint64(0x1710) != 19 {
		t.Fatal("file attributes")
	}
	checkCall(t, p, 0, 35, atCWD, 0x1100)
	checkCall(t, p, -116, 265, 0, 0x1200, 0)
}

func TestParentTraceSyscalls(t *testing.T) {
	p := notificationTask(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Interpret, p.Stopped, p.next = true, true, p.ID
	checkCall(t, p, 2, 220, 17)
	q := p.tasks[2]
	q.Stopped = false
	defer q.exit(0, 0, nil)
	checkCall(t, q, 0, 117, 0)
	q.signal(19)
	checkCall(t, p, 2, 260, 2, 0x1800, 0)
	if uint32(p.Uint64(0x1800)) != 0x137f {
		t.Fatal("no trace stop")
	}
	checkCall(t, p, 0, 117, 0x4200, 2, 0, 1)
	checkCall(t, p, 0, 117, 24, 2, 0, 0)
	if !q.Protect(0x3000, 4096, 7) || !q.Put32(0x3000, 0xd4000001) {
		t.Fatal("svc")
	}
	q.PC, q.X[8] = 0x3000, 172
	q.tick()
	if !q.suspended() {
		t.Fatal("missing entry stop")
	}
	checkCall(t, p, 2, 260, 2, 0x1800, 0)
	if uint32(p.Uint64(0x1800)) != 0x857f {
		t.Fatal("missing TRACESYSGOOD")
	}
	checkCall(t, p, 0, 117, 0x4201, 2, 0, 0x1900)
	if p.Uint64(0x1900) != 1 {
		t.Fatal("entry message")
	}
	checkCall(t, p, 0, 117, 0x4200, 2, 0, 0)
	checkCall(t, p, 80, 117, 0x420e, 2, 80, 0x1900)
	checkCall(t, p, 0, 117, 0x4200, 2, 0, 1)
	if p.Uint64(0x1908) != 0x3004 || p.Uint64(0x1918) != 172 {
		t.Fatal("entry info")
	}
	checkCall(t, p, 0, 117, 24, 2, 0, 0)
	q.tick()
	checkCall(t, p, 2, 260, 2, 0x1800, 0)
	checkCall(t, p, 0, 117, 0x4201, 2, 0, 0x1900)
	if p.Uint64(0x1900) != 2 {
		t.Fatal("exit message")
	}
	checkCall(t, p, 33, 117, 0x420e, 2, 80, 0x1900)
	if p.Uint64(0x1918) != 2 {
		t.Fatal("getpid result")
	}
	p.words(0x1900, 0x2000, 272)
	checkCall(t, p, 0, 117, 0x4204, 2, 1, 0x1900)
	if p.Uint64(0x2000) != 2 || p.Uint64(0x2100) != 0x3004 {
		t.Fatal("registers")
	}
	checkCall(t, p, 0, 117, 17, 2, 0, 0)
	if q.suspended() || q.Ptrace != nil {
		t.Fatal("detach")
	}
}
