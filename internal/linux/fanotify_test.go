package linux

import (
	"bytes"
	"testing"
)

func TestFanotifyUnprivileged(t *testing.T) {
	p := notificationTask(t)
	for _, flags := range []uint64{0, 4, fanFID | 8, fanFID | 16, fanFID | 32, fanFID | 64, fanFID | 128, fanFID | 256, fanFID | 0x2000} {
		checkCall(t, p, -1, 262, flags)
	}
	for _, flags := range []uint64{fanName, fanTargetFID, fanFID | fanName, fanDirFID | fanName | fanTargetFID, fanFID | fanReportMnt, fanFID | 0x8000} {
		checkCall(t, p, -22, 262, flags)
	}
	checkCall(t, p, -22, 262, fanFID, 3)
	checkCall(t, p, -22, 262, fanFID, 0x10000)
	num, args := translateX86(300, [6]uint64{fanFID | 3, 0x8000})
	checkCall(t, p, 0, num, args[:]...)
	checkCall(t, p, 1, 25, 0, 1)
	checkCall(t, p, nonblock|2, 25, 0, 3)
	checkCall(t, p, 0, 62, 0, 10, 0)
	checkCall(t, p, -22, 64, 0, 0x1000, 8)
	p.Put64(0x1000, 1<<32)
	checkCall(t, p, -2, 64, 0, 0x1000, 8)
	checkCall(t, p, -14, 64, 0, 0, 8)
	checkCall(t, p, -9, 263, 9, fanFlush)
	checkCall(t, p, -22, 263, 9, fanAdd, 1<<32)
	checkCall(t, p, -1, 263, 0, fanAdd|16, inOpen)
	checkCall(t, p, -1, 263, 0, fanFlush|256)
	checkCall(t, p, -22, 263, 0, fanFlush|fanAdd)
	checkCall(t, p, -22, 263, 0, fanAdd, 0x10000)
	checkCall(t, p, -22, 263, 0, fanAdd, fanRename)
	checkCall(t, p, -9, 263, 0, fanAdd, inOpen, atCWD)
	checkCall(t, p, -14, 263, 0, fanAdd, inOpen, atCWD, 0x6000)
	if err := p.FS.WriteFile("/tmp/no", nil, 0); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1000, []byte("/tmp/no\x00"))
	checkCall(t, p, -20, 263, 0, fanAdd|8, inOpen, atCWD, 0x1000)
	checkCall(t, p, -13, 263, 0, fanAdd, inOpen, atCWD, 0x1000)
}

func checkFanRecord(t *testing.T, p *task, addr, size, mask, pid uint64) {
	t.Helper()
	if p.Uint64(addr) != size|3<<32|24<<48 || p.Uint64(addr+8) != mask || p.Uint64(addr+16) != pid<<32|0xffffffff {
		t.Fatalf("event %x metadata=%x mask=%x pid/fd=%x", addr, p.Uint64(addr), p.Uint64(addr+8), p.Uint64(addr+16))
	}
}

func TestFanotifyFIDQueueAndHandle(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	p.Write(0x1100, []byte("/tmp/file\x00"))
	checkCall(t, p, 0, 262, fanFID|3, cloexec)
	checkCall(t, p, 1, 56, atCWD, 0x1000, 0x200000)
	checkCall(t, p, 0, 263, 0, fanAdd|8, inCreate|inOpen|inModify|inCloseWrite|fanChild, 1)
	checkCall(t, p, -11, 63, 0, 0x2000, 60)
	checkCall(t, p, 2, 56, atCWD, 0x1100, 0x42, 0600)
	checkCall(t, p, 1, 64, 2, 0x1000, 1)
	checkCall(t, p, 0, 57, 2)
	checkCall(t, p, 0, 29, 0, 0x541b, 0x1200)
	if p.ready(0, 1) != 1 || p.Uint64(0x1200) != 120 {
		t.Fatal("expected two 60-byte events")
	}
	checkCall(t, p, -22, 63, 0, 0x2000, 59)
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, 0, 263, 0, fanFlush)
	checkCall(t, q, 60, 63, 0, 0x2000, 119)
	checkCall(t, q, 60, 63, 0, 0x2100, 60)
	checkFanRecord(t, q, 0x2000, 60, inCreate, 1)
	checkFanRecord(t, q, 0x2100, 60, inOpen|inModify|inCloseWrite, 1)
	checkCall(t, q, 0, 43, 0x1000, 0x3000)
	for i := range uint64(2) {
		info := 0x2018 + 0x100*i
		q.Put32(0x3100, 16)
		checkCall(t, q, 0, 264, atCWD, 0x1000+0x100*i, 0x3100, 0x3200, 0)
		var expected, got [24]byte
		if uint32(q.Uint64(info)) != 36<<16|1 || q.Uint64(info+4) != q.Uint64(0x3038) ||
			!q.Read(0x3100, expected[:]) || !q.Read(info+12, got[:]) || got != expected {
			t.Fatalf("FID %d = %x, want %x", i, got, expected)
		}
	}
	if len(q.fds) != 2 || q.ready(0, 1) != 0 {
		t.Fatal("FID delivery allocated descriptors or left unread events")
	}
	checkCall(t, q, -1, 265, 1, 0x2124, 0)
	q.EffectiveCaps |= 1 << capDACReadSearch
	checkCall(t, q, 2, 265, 1, 0x2124, 0)
	checkCall(t, q, 0, 57, 2)
	checkCall(t, q, -11, 63, 0, 0x2000, 60)
}

func TestFanotifyRenameAndLastClose(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	p.Write(0x1100, []byte("/tmp/a\x00"))
	p.Write(0x1200, []byte("/tmp/b\x00"))
	checkCall(t, p, 0, 262, fanFIDFlags|2)
	checkCall(t, p, 0, 263, 0, fanAdd, fanRename, atCWD, 0x1000)
	checkCall(t, p, 1, 56, atCWD, 0x1100, 0x42, 0600)
	checkCall(t, p, 0, 263, 0, fanAdd, inMoveSelf|inDeleteSelf|inAttrib|inCloseWrite, 1)
	checkCall(t, p, 0, 38, atCWD, 0x1100, atCWD, 0x1200)
	checkCall(t, p, 200, 63, 0, 0x2000, 512)
	checkFanRecord(t, p, 0x2000, 140, fanRename, 1)
	checkFanRecord(t, p, 0x2000+140, 60, inMoveSelf, 1)
	var b [116]byte
	if !p.Read(0x2018, b[:]) || b[0] != 10 || b[40] != 12 || b[80] != 1 ||
		!bytes.Equal(b[36:40], []byte{'a', 0, 0, 0}) || !bytes.Equal(b[76:80], []byte{'b', 0, 0, 0}) {
		t.Fatalf("rename records %x", b)
	}
	checkCall(t, p, 0, 35, atCWD, 0x1200)
	checkCall(t, p, 60, 63, 0, 0x2000, 512)
	checkFanRecord(t, p, 0x2000, 60, inAttrib, 1)
	checkCall(t, p, 0, 57, 1)
	checkCall(t, p, 160, 63, 0, 0x2000, 512)
	checkFanRecord(t, p, 0x2000, 100, inCloseWrite, 1)
	checkFanRecord(t, p, 0x2000+100, 60, inDeleteSelf, 1)
	checkCall(t, p, 0, 263, 0, fanRemove, fanRename, atCWD, 0x1000)
	if len(p.fds[0].notify.Fan.Inodes) != 0 {
		t.Fatal("stale inode mark")
	}
}

func TestFanotifySharedGroup(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	p.Write(0x1100, []byte("/tmp/f\x00"))
	checkCall(t, p, 0, 262, fanFID|2)
	checkCall(t, p, 1, 23, 0)
	checkCall(t, p, 0, 263, 0, fanAdd, inCreate|inDelete|inDir, atCWD, 0x1000)
	checkCall(t, p, 0, 57, 0)
	q := ipcPeer(p)
	checkCall(t, q, 0, 34, atCWD, 0x1100, 0700)
	checkCall(t, q, 0, 35, atCWD, 0x1100, 512)
	checkCall(t, q, 0, 56, atCWD, 0x1100, 0x42, 0600)
	checkCall(t, q, 0, 57, 0)
	checkCall(t, p, 120, 63, 1, 0x2000, 512)
	checkFanRecord(t, p, 0x2000, 60, inCreate|inDelete|inDir, 0)
	checkFanRecord(t, p, 0x2000+60, 60, inCreate, 0)
	checkCall(t, p, 0, 263, 1, fanRemove, inCreate|inDelete|inDir, atCWD, 0x1000)
	checkCall(t, p, -2, 263, 1, fanRemove, inCreate, atCWD, 0x1000)
	checkCall(t, q, 0, 35, atCWD, 0x1100, 0)
	checkCall(t, p, -11, 63, 1, 0x2000, 60)
	checkCall(t, p, 0, 57, 1)
	if len(p.notifiers) != 0 {
		t.Fatal("group survived final close")
	}
}

func TestFanotifyOpenExec(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.WriteFile("/exec", staticELF(t, []uint32{0}), 0755); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1000, []byte("/exec\x00"))
	checkCall(t, p, 0, 262, fanFID|2)
	checkCall(t, p, 0, 263, 0, fanAdd, fanOpenExec, atCWD, 0x1000)
	checkCall(t, p, 1, 56, atCWD, 0x1000, 0)
	checkCall(t, p, 0, 57, 1)
	checkCall(t, p, -11, 63, 0, 0x2000, 60)
	q := ipcPeer(p)
	if err := q.exec("/exec", nil, nil); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 60, 63, 0, 0x2000, 60)
	checkFanRecord(t, p, 0x2000, 60, fanOpenExec, 0)
}
