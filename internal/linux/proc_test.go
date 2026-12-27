package linux

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestProcMountsSymlink(t *testing.T) {
	p := notificationTask(t)
	const link = "../proc/self/mounts"
	if err := p.FS.Symlink(link, "/etc/mtab"); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.Symlink("/etc/mtab", "/tmp/mounts"); err != nil {
		t.Fatal(err)
	}
	const name, buf = 0x1000, 0x2000
	p.Write(name, []byte("/etc/mtab\x00"))
	checkCall(t, p, int64(len(link)), 78, atCWD, name, buf, 64)
	p.words(buf, 0, 0, vfs.NoSymlinks)
	checkCall(t, p, -40, 437, atCWD, name, buf, 24)
	p.words(buf, 0, 0, vfs.NoXDev)
	checkCall(t, p, -18, 437, atCWD, name, buf, 24)
	checkCall(t, p, -40, 56, atCWD, name, 0x8000)
	checkCall(t, p, 0, 79, atCWD, name, buf, atNoFollow)
	if uint32(p.Uint64(buf+16))&vfs.TypeMask != vfs.Symlink {
		t.Fatal("lstat followed mtab")
	}
	checkCall(t, p, 0, 79, atCWD, name, buf, 0)
	if uint32(p.Uint64(buf+16))&vfs.TypeMask != vfs.Regular {
		t.Fatal("stat did not follow mtab")
	}
	for _, target := range []string{"/etc/mtab", "/tmp/mounts"} {
		p.Write(name, []byte(target+"\x00"))
		checkCall(t, p, 0, 48, atCWD, name, 4)
		checkCall(t, p, 0, 56, atCWD, name, 0)
		if !bytes.Equal(p.fds[0].data, p.virtual("/proc/self/mounts")) {
			t.Fatalf("mount table through %s = %q", target, p.fds[0].data)
		}
		checkCall(t, p, 0, 57, 0)
	}
}

func TestDevFDProcessSubstitution(t *testing.T) {
	p := notificationTask(t)
	const name, buf = 0x1000, 0x2000
	p.Write(name, []byte("/dev/fd/63\x00"))
	checkCall(t, p, -2, 56, atCWD, name, 0)
	checkCall(t, p, 0, 59, buf, 0)
	checkCall(t, p, 63, 24, 0, 63, 0)
	p.words(buf, 0, 0, 2) // RESOLVE_NO_MAGICLINKS
	checkCall(t, p, -40, 437, atCWD, name, buf, 24)
	checkCall(t, p, 2, 56, atCWD, name, 0)
	checkCall(t, p, 0, 57, 63)
	checkCall(t, p, -2, 56, atCWD, name, 0)
	p.Write(buf, []byte("pipe"))
	checkCall(t, p, 4, 64, 1, buf, 4)
	checkCall(t, p, 4, 63, 2, buf+16, 4)
	if got, _ := p.String(buf + 16); got != "pipe" {
		t.Fatalf("read = %q", got)
	}
}

func TestProcReopenMemfd(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("region\x00"))
	p.Write(0x1100, []byte("/proc/self/fd/0\x00"))
	checkCall(t, p, 0, 279, 0x1000, 2)
	checkCall(t, p, 6, 64, 0, 0x1000, 6)
	checkCall(t, p, 1, 56, atCWD, 0x1100, cloexec)
	checkCall(t, p, 0, 25, 1, 3)
	checkCall(t, p, 2, 25, 0, 3)
	checkCall(t, p, 1, 25, 1, 1)
	checkCall(t, p, 6, 63, 1, 0x1200, 6)
	checkCall(t, p, -9, 64, 1, 0x1200, 6)
	checkCall(t, p, -13, 222, 0, 6, 3, 1, 1)
	checkCall(t, p, -1, 25, 1, 1033, sealGrow)
	checkCall(t, p, 0, 25, 0, 1033, sealShrink)
	checkCall(t, p, sealShrink, 25, 1, 1034)
	checkCall(t, p, -1, 56, atCWD, 0x1100, 0x202)
	p = restoreIPC(t, p).tasks[p.ID]
	checkCall(t, p, 0, 25, 0, 1033, sealGrow)
	checkCall(t, p, 0, 57, 0)
	checkCall(t, p, sealShrink|sealGrow, 25, 1, 1034)
	checkCall(t, p, 6, 67, 1, 0x1200, 6, 0)
	var data [6]byte
	if !p.Read(0x1200, data[:]) || string(data[:]) != "region" {
		t.Fatalf("reopened memfd contains %q", data)
	}
}

func TestProcSelfExec(t *testing.T) {
	p := notificationTask(t)
	image := staticELF(t, []uint32{0xd2800000, 0xd2800ba8, 0xd4000001})
	if err := p.FS.WriteFile("/tmp/bin", image, 0755); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.Symlink("bin", "/tmp/alias"); err != nil {
		t.Fatal(err)
	}
	if err := p.exec("/tmp/alias", nil, nil); err != nil {
		t.Fatal(err)
	}
	if p.Exe != "/tmp/bin" {
		t.Fatalf("exe = %s", p.Exe)
	}
	addr := p.X[31] - 64
	p.Write(addr, []byte("/proc/self/exe\x00"))
	checkCall(t, p, -40, 281, atCWD, addr, 0, 0, atNoFollow)
	checkCall(t, p, resume, 221, addr, 0, 0)
}

func TestProcTaskFiles(t *testing.T) {
	p := notificationTask(t)
	defer clear(p.tasks)
	p.UID, p.GID = 42, 7
	p.Exe, p.Args, p.Env = "/bin/test", []string{"test", "two words"}, []string{"A=1"}
	p.CPUTime, p.ExitedCPU, p.StartedTicks, p.Nice = 5*clockTick, 2*clockTick, 123, -4
	if !p.Put64(0x1000, 1) || !p.Stack(0x8000, memory.PageSize) || !p.Reserve(0xa000, 2*memory.PageSize) {
		t.Fatal("memory")
	}
	if taskDir, ok := p.lookupProc("/proc/self/task"); !ok || taskDir.info(true).Nlink != 3 {
		t.Fatal("single-threaded task directory should have three links")
	}
	thread := &task{Kernel: p.Kernel, Space: p.Space, taskState: p.taskState, waiting: true}
	thread.ID, thread.Parent, thread.CPUTime, thread.ExitedCPU = 2, 1, 3*clockTick, 0
	copy(thread.Comm[:], "worker")
	p.tasks[2] = thread
	if taskDir, ok := p.lookupProc("/proc/self/task/"); !ok || taskDir.info(true).Nlink != 4 {
		t.Fatal("task directory must count both threads in addition to . and ..")
	}
	for name, want := range map[string]string{
		"/proc/self/statm":       "7 1 0 0 0 5 0\n",
		"/proc/1/cmdline":        "test\x00two words\x00",
		"/proc/1/task/2/environ": "A=1\x00",
		"/proc/self/comm":        "test\n",
		"/proc/thread-self/comm": "worker\n",
		"/proc/2/comm":           "worker\n",
	} {
		if got := string(thread.virtual(name)); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	status := string(thread.virtual("/proc/thread-self/status"))
	for _, want := range []string{"State:\tS (sleeping)", "Tgid:\t1\nPid:\t2\nPPid:\t0", "Uid:\t42\t42\t42\t42", "Gid:\t7\t7\t7\t7", "VmSize:\t28 kB", "VmRSS:\t4 kB", "Threads:\t2"} {
		if !strings.Contains(status, want) {
			t.Fatalf("missing %q in %s", want, status)
		}
	}
	for name, ticks := range map[string]string{"/proc/1/stat": "10", "/proc/self/task/1/stat": "5", "/proc/1/task/2/stat": "3"} {
		f := strings.Fields(string(p.virtual(name)))
		if len(f) != 52 || f[13] != ticks || f[17] != "16" || f[18] != "-4" || f[19] != "2" || f[21] != "123" || f[22] != "28672" || f[23] != "1" {
			t.Fatalf("unexpected %s fields %v", name, f)
		}
	}
	if p.PageAt(0x8000) != nil || p.PageAt(0x2000).Data != nil {
		t.Fatal("reading proc faulted in pages")
	}
}

func TestProcDirectories(t *testing.T) {
	p := notificationTask(t)
	defer clear(p.tasks)
	p.Exe = "/test"
	if err := p.FS.WriteFile(p.Exe, []byte("test"), 0755); err != nil {
		t.Fatal(err)
	}
	p.tasks[2] = &task{Kernel: p.Kernel, taskState: taskState{ID: 2, Group: 1, Parent: 1}}
	p.tasks[3] = &task{Kernel: p.Kernel, taskState: taskState{ID: 3, Group: 3, Parent: 1, UID: 42, GID: 7, Exited: true}}
	const at, buf = 0xffffff9c, 0x2000
	put := func(name string) uint64 {
		t.Helper()
		if !p.Write(0x1000, []byte(name+"\x00")) {
			t.Fatal("write name")
		}
		return 0x1000
	}
	list := func(fd uint64) map[string]byte {
		t.Helper()
		got := map[string]byte{}
		for {
			n := p.syscall(61, [6]uint64{fd, buf, 64})
			if n == 0 {
				return got
			}
			var b [64]byte
			if n < 0 || !p.Read(buf, b[:n]) {
				t.Fatalf("getdents64 = %d", n)
			}
			for off := 0; off < int(n); {
				length := int(le.Uint16(b[off+16:]))
				name, ok := p.String(buf + uint64(off) + 19)
				if !ok || length == 0 || got[name] != 0 {
					t.Fatalf("invalid directory entry %q at %d", name, off)
				}
				got[name] = b[off+18]
				off += length
			}
		}
	}
	checkCall(t, p, 0, 56, at, put("/proc"), 0x4000)
	if entries := list(0); entries["1"] != 4 || entries["2"] != 0 || entries["3"] != 4 || entries["self"] != 10 || entries["stat"] != 8 || entries["net"] != 4 {
		t.Fatalf("proc root %v", entries)
	}
	checkCall(t, p, 1, 56, 0, put("1"), 0x4000)
	checkCall(t, p, 2, 56, 1, put("task"), 0x4000)
	if entries := list(2); entries["1"] != 4 || entries["2"] != 4 || entries["3"] != 0 {
		t.Fatalf("task dir %v", entries)
	}
	checkCall(t, p, 0, 48, 1, put("task/2/status"), 4)
	checkCall(t, p, -2, 56, 2, put("3/stat"), 0)
	checkCall(t, p, 3, 56, 1, put("statm"), 0)
	if !p.Put64(0x3000, 1) {
		t.Fatal("fault page in")
	}
	checkCall(t, p, 0, 62, 3, 0, 0)
	checkCall(t, p, 14, 63, 3, buf, 64)
	var statm [14]byte
	if !p.Read(buf, statm[:]) || string(statm[:]) != "4 3 0 0 0 4 0\n" {
		t.Fatalf("statm after rewind %q", statm)
	}
	checkCall(t, p, 0, 80, 1, buf)
	if uint32(p.Uint64(buf+16))&vfs.TypeMask != vfs.Directory {
		t.Fatal("fstat did not report directory")
	}
	checkCall(t, p, 0, 79, 0, put("3"), buf, 0)
	if p.Uint64(buf+24) != 7<<32|42 {
		t.Fatal("process directory ownership")
	}
	checkCall(t, p, 5, 78, 1, put("exe"), buf, 64)
	checkCall(t, p, 0, 79, 1, put("exe"), buf, 256)
	if uint32(p.Uint64(buf+16))&vfs.TypeMask != vfs.Symlink {
		t.Fatal("lstat exe")
	}
	checkCall(t, p, 0, 79, 1, put("exe"), buf, 0)
	if uint32(p.Uint64(buf+16))&vfs.TypeMask != vfs.Regular {
		t.Fatal("stat exe")
	}
	if !strings.HasPrefix(string(p.virtual("/proc/3/stat")), "3 () Z ") {
		t.Fatal("zombie missing")
	}
	delete(p.tasks, 3)
	checkCall(t, p, 0, 62, 0, 0, 0)
	if list(0)["3"] != 0 || p.open("/proc/3/stat", 0, 0) != -2 {
		t.Fatal("reaped process still visible")
	}
	if _, err := p.FS.Lookup("/proc/1", true); err == nil {
		t.Fatal("proc entries leaked to guest disk")
	}
}
