package linux

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestMountAPI(t *testing.T) {
	p := notificationTask(t)
	for i, s := range []string{"tmpfs", "mode", "0700", "/tmp/a", "", "/tmp/b", "/tmp/c", "/tmp/d"} {
		p.Write(0x1000+uint64(i)*0x100, []byte(s+"\x00"))
		if strings.HasPrefix(s, "/") {
			if err := p.FS.Mkdir(s, 0755); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkCall(t, p, 0, 430, 0x1000, 1)
	checkCall(t, p, 0, 431, 0, 1, 0x1100, 0x1200)
	checkCall(t, p, 0, 431, 0, 6)
	checkCall(t, p, 1, 432, 0, 1, 0)
	checkCall(t, p, 0, 429, 1, 0x1400, atCWD, 0x1300, 4)
	a, err := p.FS.Lookup("/tmp/a", true)
	if err != nil || a.Stat().Mode != 0040700 {
		t.Fatal("mode", err)
	}
	checkCall(t, p, 2, 433, atCWD, 0x1300, 1)
	if err = p.FS.WriteFile("/tmp/a/x", []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 3, 428, atCWD, 0x1300, 1)
	checkCall(t, p, 0, 429, 3, 0x1400, atCWD, 0x1500, 4)
	p.words(0x1800, 1, 0, 0, 0)
	checkCall(t, p, 0, 442, atCWD, 0x1500, 0, 0x1800, 32)
	if fd := p.open("/tmp/b/x", 1, 0); fd != -30 {
		t.Fatal("writable read-only mount", fd)
	}
	checkCall(t, p, 4, 467, atCWD, 0x1300, 1, 0x1800, 32)
	checkCall(t, p, 0, 429, 4, 0x1400, atCWD, 0x1600, 4)
	checkCall(t, p, 0, 429, atCWD, 0x1600, atCWD, 0x1700, 0)
	p.words(0x1900, 24, ^uint64(0), 0)
	checkCall(t, p, 8, 458, 0x1900, 0x2000, 16, 0)
	id := p.Uint64(0x2038)
	p.words(0x1900, 24, id, 0)
	checkCall(t, p, 0, 458, 0x1900, 0x2000, 16, 0)
	p.words(0x1900, 24, id, 0x3b)
	checkCall(t, p, -75, 457, 0x1900, 0x2100, 512, 0)
	checkCall(t, p, 0, 457, 0x1900, 0x2100, 1024, 0)
	if p.Uint64(0x2128) != id {
		t.Fatal("statmount ID")
	}
	offset := p.Uint64(0x2168) >> 32
	if name, ok := p.String(0x2300 + offset); !ok || name != "/tmp/d" {
		t.Fatal(name)
	}
	checkCall(t, p, 0, 39, 0x1700, 0)
	checkCall(t, p, 0, 39, 0x1500, 0)
	checkCall(t, p, 0, 57, 3)
	checkCall(t, p, 0, 57, 4)
	checkCall(t, p, 0, 39, 0x1300, 0)
}

func TestPivotGuest(t *testing.T) {
	p := notificationTask(t)
	for i, s := range []string{"tmpfs", "/tmp/root", "/tmp/root/old", "/old", "/old/proc", "/proc", "proc"} {
		p.Write(0x1000+uint64(i)*0x100, []byte(s+"\x00"))
	}
	if err := p.fs().Mkdir("/tmp/root", 0755); err != nil {
		t.Fatal(err)
	}
	p.newMountNS()
	checkCall(t, p, -22, 41, 0x1100, 0x1100)
	checkCall(t, p, 0, 40, 0x1000, 0x1100, 0x1000)
	for _, s := range []string{"old", "proc", "cwd"} {
		if err := p.fs().Mkdir("/tmp/root/"+s, 0755); err != nil {
			t.Fatal(err)
		}
	}
	p.Dir = "/tmp/root/cwd"
	checkCall(t, p, 0, 56, atCWD, 0x1100, 0)
	checkCall(t, p, 0, 41, 0x1100, 0x1200)
	if p.Dir != "/cwd" || p.fds[0].name != "/" {
		t.Fatal(p.Dir, p.fds[0].name)
	}
	if _, err := p.FS.Lookup("/cwd", true); err == nil {
		t.Fatal("pivot escaped mount namespace")
	}
	if _, err := p.fs().Lookup("/old/tmp", true); err != nil {
		t.Fatal(err)
	}
	if p.virtual("/proc/mounts") != nil || !strings.Contains(string(p.virtual("/old/proc/self/mounts")), "rootfs /old rootfs") {
		t.Fatal("unexpected proc mount table", string(p.virtual("/old/proc/self/mounts")))
	}
	checkCall(t, p, 0, 40, 0x1600, 0x1500, 0x1600)
	checkCall(t, p, 0, 39, 0x1300, 2)
	if m := string(p.virtual("/proc/self/mounts")); !strings.Contains(m, "proc /proc proc") || strings.Contains(m, "/old") {
		t.Fatal(m)
	}
}

func TestRootfsFreeSpace(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/\x00"))
	checkCall(t, p, 0, 43, 0x1000, 0x1100)
	free := p.Uint64(0x1118)
	if free <= p.MaxPages {
		t.Fatalf("rootfs free space limited by process memory: %d blocks", free)
	}
	if !p.Map(0x6000, 4096, 3, false) {
		t.Fatal("map")
	}
	if err := p.fs().WriteFile("/tmp/data", make([]byte, 4097), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.fs().Link("/tmp/data", "/tmp/alias"); err != nil {
		t.Fatal(err)
	}
	n, err := p.fs().Open("/tmp/data", 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.Truncate(64 << 30); err != nil {
		t.Fatal(err)
	}
	if err := p.fs().WriteFile("/dev/shm/data", []byte("shared"), 0600); err != nil {
		t.Fatal(err)
	}
	checkCall(t, p, 0, 43, 0x1000, 0x1100)
	if got := p.Uint64(0x1120); got != free-2 {
		t.Fatalf("available blocks = %d, want %d", got, free-2)
	}
}

func TestRecursiveBindAndRemount(t *testing.T) {
	p := notificationTask(t)
	for i, s := range []string{"tmpfs", "/tmp/src", "/tmp/dst", "/tmp/src/nested", "size=8k", "/tmp/dst/nested", "size=4k", "/tmp/moved"} {
		p.Write(0x1000+uint64(i)*0x100, []byte(s+"\x00"))
	}
	for _, dir := range []string{"src/nested", "dst", "moved"} {
		if err := p.fs().MkdirAll("/tmp/"+dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	checkCall(t, p, 0, 40, 0x1000, 0x1300, 0x1000, 0, 0x1400)
	checkCall(t, p, 0, 40, 0x1100, 0x1200, 0, 0x5000)
	if err := p.fs().WriteFile("/tmp/dst/nested/data", []byte("X"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := p.fs().ReadFile("/tmp/src/nested/data"); err != nil || string(b) != "X" {
		t.Fatal(string(b), err)
	}
	checkCall(t, p, 0, 43, 0x1500, 0x1900)
	if p.Uint64(0x1910) != 2 || p.Uint64(0x1918) != 1 {
		t.Fatal("statfs before remount")
	}
	checkCall(t, p, 0, 40, 0x1000, 0x1300, 0x1000, 32, 0x1600)
	checkCall(t, p, 0, 43, 0x1500, 0x1900)
	if p.Uint64(0x1910) != 1 || p.Uint64(0x1918) != 0 {
		t.Fatal("statfs after remount")
	}
	checkCall(t, p, 0, 56, atCWD, 0x1500, 0)
	p.Dir = "/tmp/dst/nested"
	checkCall(t, p, 0, 40, 0x1200, 0x1700, 0, 8192)
	if p.fds[0].name != "/tmp/moved/nested" || p.Dir != "/tmp/moved/nested" {
		t.Fatal(p.Dir, p.fds[0].name)
	}
	checkCall(t, p, -16, 39, 0x1700, 0)
}

func TestQuotaInactive(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("/tmp\x00"))
	checkCall(t, p, 0, 60, 0x80000100)
	checkCall(t, p, -22, 60, 0x80000103)
	checkCall(t, p, -15, 60, 0x80000500, 0x1000)
	checkCall(t, p, -9, 443, 0, 0x80000400)
	checkCall(t, p, 0, 56, atCWD, 0x1000, 0)
	checkCall(t, p, -3, 443, 0, 0x80000400)
	checkCall(t, p, -3, 443, 0, 0x80000501)
	checkCall(t, p, -95, 443, 0, 0x80000200)
}

func TestAlpineMount(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	fs, err := vfs.Load(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(ctx, fs, Options{CPUs: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	cmd := `set -e
mkdir /tmp/a /tmp/b /tmp/p /tmp/s
echo covered >/tmp/a/old
mount -t tmpfs -o mode=0700,size=1m tmpfs /tmp/a
test ! -f /tmp/a/old
echo new >/tmp/a/test
mount --bind /tmp/a /tmp/b
cat /tmp/b/test
echo second >/tmp/b/test
cat /tmp/a/test
mount -t proc proc /tmp/p
grep -q '/tmp/b' /tmp/p/self/mountinfo
grep -q 'tmpfs /tmp/a tmpfs' /proc/mounts
mount -t sysfs sysfs /tmp/s
cat /tmp/s/devices/system/cpu/online
umount /tmp/p
umount /tmp/s
umount /tmp/b
umount /tmp/a
cat /tmp/a/old`
	proc, err := k.Spawn(ctx, Command{Path: "sh", Args: []string{"-c", cmd}})
	if err != nil {
		t.Fatal(err)
	}
	proc.Stdin.Close()
	result, err := proc.Wait()
	out, stderr := proc.Output()
	if err != nil || result.ExitCode != 0 || string(out) != "new\nsecond\n0\ncovered\n" || len(stderr) != 0 {
		t.Fatalf("exit=%+v err=%v stdout=%q stderr=%q", result, err, out, stderr)
	}
}
