package linux

import "testing"

func TestPTYSlaveReopen(t *testing.T) {
	p := notificationTask(t)
	if p.open("/dev/ptmx", 2, 0) != 0 || p.open("/dev/pts/0", 2, 0) != 1 || p.open("/dev/pts/0", 2, 0) != 2 {
		t.Fatal("opening PTY")
	}
	p = restoreIPC(t, p).tasks[p.ID]
	p.Write(0x1000, []byte("ab"))
	checkCall(t, p, 0, 57, 1)
	checkCall(t, p, 1, 64, 2, 0x1000, 1)
	checkCall(t, p, 0, 57, 2)
	checkCall(t, p, 1, 63, 0, 0x1100, 2)
	checkCall(t, p, -5, 63, 0, 0x1101, 1)
	if p.open("/dev/pts/0", 2, 0) != 1 || p.ready(0, 1) != 0 {
		t.Fatal("master still hung up after reopening slave")
	}
	checkCall(t, p, 1, 64, 1, 0x1001, 1)
	checkCall(t, p, 1, 63, 0, 0x1101, 1)
	if p.Uint64(0x1100) != 0x6261 {
		t.Fatal("missing output across PTY slave opens")
	}
}
