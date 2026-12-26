package linux

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestSysVMessages(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	checkCall(t, p, -2, 186, 42, 0)
	checkCall(t, p, 1, 186, 42, 01600)
	checkCall(t, q, 1, 186, 42, 0)
	checkCall(t, q, -17, 186, 42, 03600)
	checkCall(t, q, -42, 188, 1, 0x1200, 8, 0, ipcNowait)
	checkBlocked(t, q, 188, 1, 0x1200, 8, 0, 0)
	p.words(0x1100, 3, 30)
	checkCall(t, p, 0, 189, 1, 0x1100, 8, 0)
	checkCall(t, q, 8, 188, 1, 0x1200, 8, 0, 0)
	if q.Uint64(0x1200) != 3 || q.Uint64(0x1208) != 30 {
		t.Fatal("received wrong type or payload")
	}
	for _, typ := range []uint64{3, 2, 1} {
		p.words(0x1100, typ, typ*10)
		checkCall(t, p, 0, 189, 1, 0x1100, 8, 0)
	}
	checkCall(t, q, 8, 188, 1, 0x1200, 8, ^uint64(2), 0)
	if q.Uint64(0x1200) != 1 {
		t.Fatal("negative type did not select lowest matching type")
	}
	checkCall(t, q, -7, 188, 1, 0x1200, 2, 3, 0)
	checkCall(t, q, 2, 188, 1, 0x1200, 2, 3, 010000)
	checkCall(t, q, 0, 187, 1, 2, 0x1300)
	if q.Uint64(0x1348) != 8 || q.Uint64(0x1350) != 1 {
		t.Fatal("queue accounting")
	}
	q.Put64(0x1358, 8)
	checkCall(t, q, 0, 187, 1, 1, 0x1300)
	checkCall(t, p, -11, 189, 1, 0x1100, 8, ipcNowait)
	checkBlocked(t, p, 189, 1, 0x1100, 8, 0)
	checkCall(t, q, 0, 187, 1, 0)
	checkCall(t, p, -43, 189, 1, 0x1100, 8, 0)
}

func TestSysVSemaphores(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	checkCall(t, p, 1, 190, 0, 2, 0600)
	checkCall(t, p, 0, 191, 1, 0, 16, 1)
	q.Write(0x1100, []byte{0, 0, 255, 255, 0, 0, 1, 0, 255, 255, 0, 0})
	checkCall(t, q, -11, 192, 1, 0x1100, 2, 0x1200)
	checkBlocked(t, q, 193, 1, 0x1100, 2)
	checkCall(t, p, 1, 191, 1, 1, 14)
	checkCall(t, p, 1, 191, 1, 0, 12)
	checkCall(t, p, 0, 191, 1, 1, 16, 1)
	checkCall(t, q, 0, 193, 1, 0x1100, 2)
	checkCall(t, p, 0, 191, 1, 0, 12)
	checkCall(t, p, 0, 191, 1, 1, 12)
	q.Write(0x1100, []byte{1, 0, 2, 0, 0, 16})
	checkCall(t, q, 0, 193, 1, 0x1100, 1)
	checkCall(t, p, 2, 191, 1, 1, 12)
	q.exit(0, 0, nil)
	checkCall(t, p, 0, 191, 1, 1, 12)
	p.Put32(0x1100, 2<<16|1)
	checkCall(t, p, 0, 191, 1, 0, 17, 0x1100)
	checkCall(t, p, 0, 191, 1, 0, 13, 0x1200)
	if p.Uint64(0x1200) != 2<<16|1 {
		t.Fatal("SETALL/GETALL")
	}
}

func TestSysVSharedMemory(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	checkCall(t, p, 1, 194, 42, 4097, 01600)
	checkCall(t, p, 0x6000, 196, 1, 0x6000, 0)
	checkCall(t, q, 0xa000, 196, 1, 0xa123, 030000)
	p.Put32(0x7000, 42)
	if q.Uint64(0xb000) != 42 || q.Put32(0xb000, 13) {
		t.Fatal("readonly alias")
	}
	checkBlocked(t, q, 98, 0xb000, 0, 42)
	checkCall(t, p, 1, 98, 0x7000, 1, 1)
	checkCall(t, q, 0, 98, 0xb000, 0, 42)
	checkCall(t, p, 0, 195, 1, 2, 0x1100)
	if p.Uint64(0x1130) != 4097 || p.Uint64(0x1158) != 2 {
		t.Fatal("shmctl metadata")
	}
	checkCall(t, p, 0, 195, 1, 0)
	checkCall(t, p, -2, 194, 42, 0, 0)
	checkCall(t, p, 0, 197, 0x6000)
	if q.Uint64(0xb000) != 42 {
		t.Fatal("IPC_RMID detached a live alias")
	}
	q.exit(0, 0, nil)
	checkCall(t, p, -22, 195, 1, 2, 0x1100)
}

func TestSysVSnapshot(t *testing.T) {
	p := notificationTask(t)
	q := ipcPeer(p)
	checkCall(t, p, 1, 194, 0, 4096, 0600)
	checkCall(t, p, 0x6000, 196, 1, 0x6000, 0)
	checkCall(t, q, 0xa000, 196, 1, 0xa000, 0)
	p.Put64(0x6000, 42)
	checkCall(t, p, 2, 190, 0, 1, 0600)
	checkCall(t, p, 0, 191, 2, 0, 16, 4)
	checkCall(t, p, 3, 186, 0, 0600)
	p.words(0x1100, 1, 2)
	checkCall(t, p, 0, 189, 3, 0x1100, 8)
	k := restoreIPC(t, p)
	a, b := k.tasks[1], k.tasks[2]
	if b.Uint64(0xa000) != 42 {
		t.Fatal("lost shared contents")
	}
	b.Put64(0xa000, 43)
	if a.Uint64(0x6000) != 43 {
		t.Fatal("lost shared alias")
	}
	checkCall(t, a, 0, 197, 0x6000)
	checkCall(t, b, 0, 197, 0xa000)
	checkCall(t, a, 0x6000, 196, 1, 0x6000, 0)
	if a.Uint64(0x6000) != 43 {
		t.Fatal("segment lost between attaches")
	}
	checkCall(t, b, 4, 191, 2, 0, 12)
	checkCall(t, b, 8, 188, 3, 0x1100, 8, 0)
	if b.Uint64(0x1108) != 2 {
		t.Fatal("lost queued message")
	}
}

func TestAlpineIPC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	fs, err := vfs.Load(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(ctx, fs, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	cmd := `set -e
mkfifo /tmp/queue
cat /tmp/queue &
echo payload > /tmp/queue
wait
job() {
  exec 3>/tmp/lock
  flock -s 3
  touch /tmp/$1
  while [ ! -e /tmp/$2 ]; do sleep 0.01; done
  flock -x 3
  echo locked
  flock -un 3
}
job a b &
job b a &
wait
ipcs`
	proc, err := k.Spawn(ctx, Command{Path: "sh", Args: []string{"-c", cmd}})
	if err != nil {
		t.Fatal(err)
	}
	proc.Stdin.Close()
	result, err := proc.Wait()
	out, stderr := proc.Output()
	if err != nil || result.ExitCode != 0 || !strings.HasPrefix(string(out), "payload\nlocked\nlocked\n") || len(stderr) != 0 {
		t.Fatalf("exit=%+v err=%v stdout=%q stderr=%q", result, err, out, stderr)
	}
}

func TestSysVControlLayouts(t *testing.T) {
	for _, test := range []struct {
		platform             string
		created, count, size uint64
	}{
		{"linux/arm64", 56, 64, 88},
		{"linux/amd64", 64, 80, 104},
	} {
		t.Run(test.platform, func(t *testing.T) {
			p := notificationTask(t)
			p.Platform = test.platform
			checkCall(t, p, 1, 190, 0, 3, 0600)
			checkCall(t, p, -22, 191, 1, 0, 0x102, 0x1200)
			p.ipc.Objects[1].Created = 12345
			p.Put64(0x1200+test.size, 42)
			checkCall(t, p, 0, 191, 1, 0, 2, 0x1200)
			if p.Uint64(0x1200+test.created) != 12345 || p.Uint64(0x1200+test.count) != 3 || p.Uint64(0x1200+test.size) != 42 {
				t.Fatal("wrong semid64_ds layout")
			}
			checkCall(t, p, 2, 186, 0, 0600)
			checkCall(t, p, -22, 187, 2, 0x102, 0x1200)
			checkCall(t, p, 3, 194, 0, 4096, 0600)
			checkCall(t, p, -22, 195, 3, 0x102, 0x1200)
		})
	}
}
