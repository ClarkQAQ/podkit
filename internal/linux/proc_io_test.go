package linux

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/storage/disk"
)

func TestProcNetwork(t *testing.T) {
	p := notificationTask(t)
	p.words(0x1100, 0x3412000a, 0, 0x0100000000000000, 0)
	checkCall(t, p, 0, 198, afInet6, sockStream)
	checkCall(t, p, 0, 200, 0, 0x1100, 28)
	checkCall(t, p, 0, 201, 0, 1)
	checkCall(t, p, 1, 198, afInet6, sockDgram)
	checkCall(t, p, 0, 200, 1, 0x1100, 28)
	checkCall(t, p, 2, 23, 0)
	for _, name := range []string{"tcp6", "udp6"} {
		tab := string(p.virtual("/proc/net/" + name))
		if !strings.Contains(tab, "00000000000000000000000001000000:1234 ") || strings.Count(tab, "\n") != 2 || string(p.virtual("/proc/self/net/"+name)) != tab {
			t.Fatal(tab)
		}
		if strings.Contains(string(p.virtual("/proc/net/"+name[:3])), ":1234 ") {
			t.Fatal("leaked IPv6 socket into IPv4 table")
		}
	}
	if !strings.Contains(string(p.virtual("/proc/net/dev")), "lo:") {
		t.Fatal("missing loopback")
	}
	checkCall(t, p, 0, 199, afUnix, sockStream, 0, 0x1000)
	if strings.Count(string(p.virtual("/proc/net/unix")), "\n") != 3 {
		t.Fatal("missing socket pair")
	}
}

func TestDiskStats(t *testing.T) {
	p := notificationTask(t)
	if p.virtual("/proc/diskstats") == nil {
		t.Fatal("no diskstats without devices")
	}
	name := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(name, make([]byte, 2048), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := disk.OpenFile(name, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	p.Disks = []disk.Device{d}
	if err := p.FS.Mknod("/dev/vda", 0060660); err != nil {
		t.Fatal(err)
	}
	if p.open("/dev/vda", 2, 0) != 0 {
		t.Fatal("open disk")
	}
	checkCall(t, p, 512, 68, 0, 0x1000, 512, 0)
	checkCall(t, p, 1024, 67, 0, 0x2000, 1024, 0)
	checkCall(t, p, 0, 82, 0)
	got := strings.Fields(string(p.virtual("/proc/diskstats")))
	if len(got) != 20 || got[2] != "vda" || got[3] != "1" || got[5] != "2" || got[7] != "1" || got[9] != "1" || got[18] != "1" {
		t.Fatal(got)
	}
}

func TestGuestLog(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -1, 116, 10)
	p.EffectiveCaps |= 1 << capSyslog
	n := int64(len(p.log.Data))
	checkCall(t, p, logCapacity, 116, 10)
	checkCall(t, p, n, 116, 9)
	checkCall(t, p, n, 116, 4, 0x1000, 1024)
	if !bytes.Contains(p.log.Data, []byte("256 MiB")) {
		t.Fatal("missing guest startup")
	}
	checkCall(t, p, 0, 116, 3, 0x1000, 1024)
	checkCall(t, p, n, 116, 2, 0x1000, 1024)
	checkBlocked(t, p, 116, 2, 0x1000, 1024)
	p.logMessage(3, "guest event")
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, int64(len(p.log.Data))-n, 116, 2, 0x1000, 1024)
	checkCall(t, q, 0, 116, 9)
	checkCall(t, q, int64(len(p.log.Data))-n, 116, 3, 0x1000, 1024)
}

func TestFanotify(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	p.Write(0x1100, []byte("/tmp/file\x00"))
	p.Put64(0x1200, 42)
	checkCall(t, p, -1, 262, 4, 0)
	checkCall(t, p, -1, 262, 3, cloexec)
	if fd := p.newFanGroup(3, cloexec); fd != 0 {
		t.Fatal("classic group", fd)
	}
	checkCall(t, p, -22, 263, 0, 1, inCreate, atCWD, 0x1000)
	checkCall(t, p, 0, 263, 0, 9, inOpen|inModify|inCloseWrite|fanChild, atCWD, 0x1000)
	checkCall(t, p, -11, 63, 0, 0x2000, 24)
	checkCall(t, p, 1, 56, atCWD, 0x1100, 0x42, 0600)
	checkCall(t, p, 8, 64, 1, 0x1200, 8)
	checkCall(t, p, 0, 57, 1)
	if p.ready(0, 1) != 1 {
		t.Fatal("not readable")
	}
	checkCall(t, p, -22, 63, 0, 0x2000, 23)
	q := restoreIPC(t, p).tasks[p.ID]
	checkCall(t, q, 24, 63, 0, 0x2000, 24)
	if q.Uint64(0x2000) != 24|3<<32|24<<48 || q.Uint64(0x2008) != inOpen|inModify|inCloseWrite || q.Uint64(0x2010) != 1<<32|1 || !q.clo[1] {
		t.Fatal("bad fanotify metadata")
	}
	checkCall(t, q, 8, 63, 1, 0x1300, 8)
	if q.Uint64(0x1300) != 42 {
		t.Fatal("bad event fd")
	}
	checkCall(t, q, 0, 57, 1)
	checkCall(t, q, 0, 263, 0, 128)
	checkCall(t, q, 1, 56, atCWD, 0x1100, 0)
	checkCall(t, q, -11, 63, 0, 0x2000, 24)
}
