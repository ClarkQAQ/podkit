package linux

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"io/fs"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func llCreate(t *testing.T, p *task, filesystem, network, scope uint64) uint64 {
	t.Helper()
	fd := p.freeFD(0)
	p.words(0x1000, filesystem, network, scope)
	checkCall(t, p, int64(fd), 444, 0x1000, 24)
	if !p.clo[fd] || p.fds[fd].flags&3 != 2 {
		t.Fatal("wrong ruleset file flags")
	}
	return uint64(fd)
}

func llAllow(t *testing.T, p *task, fd uint64, name string, access uint64) {
	t.Helper()
	parent := p.open(name, 0x200000, 0)
	if parent < 0 {
		t.Fatal(name, parent)
	}
	p.words(0x1100, access, uint64(parent))
	checkCall(t, p, 0, 445, fd, 1, 0x1100)
	p.closefd(int(parent))
}

func llPort(t *testing.T, p *task, fd, port, access uint64) {
	t.Helper()
	p.words(0x1100, access, port)
	checkCall(t, p, 0, 445, fd, 2, 0x1100)
}

func TestLandlockABI(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 11, 444, 0, 0, 1)
	checkCall(t, p, 15, 444, 0, 0, 2)
	checkCall(t, p, -22, 444, 0, 0, 3)
	checkCall(t, p, -22, 444, 0x1000, 0, 1)
	checkCall(t, p, -14, 444, 0, 0)
	checkCall(t, p, -22, 444, 0x1000, 7)
	checkCall(t, p, -7, 444, 0x1000, 4097)
	checkCall(t, p, -14, 444, 0x4ff9, 8)
	checkCall(t, p, -42, 444, 0x1000, 8)
	for _, values := range [][]uint64{{1 << 17}, {0, 16}, {0, 0, 4}, {1, 0, 0, 2}, {0, 1, 0, 0, 2}, {0, 0, 1, 0, 0, 2}} {
		p.words(0x1000, values...)
		checkCall(t, p, -22, 444, 0x1000, uint64(len(values)*8))
	}
	p.words(0x1000, llRead|llReadDir, 1, 1, llRead, 0, 0, 1)
	checkCall(t, p, -7, 444, 0x1000, 56)
	p.Put64(0x1030, 0)
	checkCall(t, p, 0, 444, 0x1000, 56)
	checkCall(t, p, -22, 63, 0, 0x1300, 8)
	checkCall(t, p, -22, 64, 0, 0x1300, 8)
	checkCall(t, p, -29, 62, 0, 0)
	checkCall(t, p, -9, 445, 3, 1, 0x1100)
	checkCall(t, p, -22, 445, 0, 3, 0x1100)
	checkCall(t, p, -22, 445, 0, 1, 0x1100, 2)
	checkCall(t, p, -14, 445, 0, 1, 0x4ff5)
	checkCall(t, p, -42, 445, 0, 1, 0x1100)
	if p.open("/tmp/a", 0x42, 0600) != 1 || p.open("/tmp", 0x200000, 0) != 2 {
		t.Fatal("open")
	}
	checkCall(t, p, -77, 445, 1, 1, 0x1100)
	checkCall(t, p, -9, 445, 2, 1, 0x1100)
	p.words(0x1100, llRead, 0)
	checkCall(t, p, -77, 445, 0, 1, 0x1100)
	p.words(0x1100, llRead, 4)
	checkCall(t, p, -9, 445, 0, 1, 0x1100)
	p.words(0x1100, llReadDir, 1)
	checkCall(t, p, -22, 445, 0, 1, 0x1100)
	p.words(0x1100, llWrite, 1)
	checkCall(t, p, -22, 445, 0, 1, 0x1100)
	p.Put64(0x4ff4, llRead)
	p.Put32(0x4ffc, 1)
	checkCall(t, p, 0, 445, 0, 1, 0x4ff4)
	p.words(0x1100, 0, 1)
	checkCall(t, p, 0, 445, 0, 1, 0x1100, 1)
	p.words(0x1100, 1, 65536)
	checkCall(t, p, -22, 445, 0, 2, 0x1100)
	p.Put64(0x1108, 65535)
	checkCall(t, p, -22, 445, 0, 2, 0x1100, 1)
	checkCall(t, p, 0, 445, 0, 2, 0x1100)
	checkCall(t, p, -1, 446, 0, 0)
	checkCall(t, p, -22, 446, 0, 32)
	checkCall(t, p, -77, 446, 1, 16)
	checkCall(t, p, 0, 167, 39)
	checkCall(t, p, 0, 446, 0, 16)
	checkCall(t, p, 1, 167, 39)
	checkCall(t, p, 0, 446, ^uint64(0), 4)
	for range 15 {
		checkCall(t, p, 0, 446, 0, 0)
	}
	checkCall(t, p, -7, 446, 0, 0)
}

func TestLandlockInodeLayering(t *testing.T) {
	p := notificationTask(t)
	for _, name := range []string{"/tmp/in", "/tmp/out"} {
		if err := p.FS.Mkdir(name, 0755); err != nil {
			t.Fatal(err)
		}
		if err := p.FS.WriteFile(name+"/data", []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.FS.Link("/tmp/in/data", "/tmp/out/link"); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.Symlink("../out/data", "/tmp/in/escape"); err != nil {
		t.Fatal(err)
	}
	if p.open("/tmp/out/data", 2, 0) != 0 {
		t.Fatal("preopen")
	}
	fd := llCreate(t, p, llRead|llWrite|llReadDir|llTruncate|llMakeReg, 0, 0)
	llAllow(t, p, fd, "/tmp/in", llReadDir|llRead|llMakeReg)
	llAllow(t, p, fd, "/tmp/in/data", llWrite)
	checkCall(t, p, 0, 167, 38, 1)
	checkCall(t, p, 0, 446, fd)
	// Editing a mutable ruleset cannot relax a previously installed layer.
	llAllow(t, p, fd, "/tmp/out", llRead|llWrite)
	checkCall(t, p, 0, 57, fd)
	if p.open("/tmp/out", 0, 0) != -13 || p.open("/tmp/in/escape", 0, 0) != -13 || p.open("/tmp/out/data", 0, 0) != -13 || p.open("/proc/self/fd/0", 0, 0) != -13 {
		t.Fatal("unexpected read access")
	}
	if p.open("/tmp/out/link", 1, 0) < 0 || p.open("/tmp/out/link", 0, 0) != -13 {
		t.Fatal("hardlink permissions")
	}
	if p.open("/tmp/in/data", 2|512, 0) != -13 || p.open("/tmp/out/new", 0x41, 0600) != -13 {
		t.Fatal("create or truncate")
	}
	if b, _ := p.FS.ReadFile("/tmp/in/data"); string(b) != "data" {
		t.Fatal("denied truncate modified file")
	}
	if _, err := p.FS.Lookup("/tmp/out/new", false); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("denied create left a file")
	}
	checkCall(t, p, 0, 46, 0, 2)
	if err := p.FS.Rename("/tmp/in", "/tmp/renamed"); err != nil {
		t.Fatal(err)
	}
	readwrite := p.open("/tmp/renamed/data", 2, 0)
	if readwrite < 0 || p.open("/tmp/renamed", 0, 0) < 0 {
		t.Fatal("inode rules lost on rename", readwrite)
	}
	checkCall(t, p, -13, 46, uint64(readwrite), 0)
	p.Write(0x1200, []byte("/tmp/renamed/data\x00"))
	checkCall(t, p, -13, 45, 0x1200, 0)
	checkCall(t, p, 0, 48, atCWD, 0x1200, 4)
	fd = llCreate(t, p, llRead, 0, 0)
	llAllow(t, p, fd, "/tmp/out", llRead)
	checkCall(t, p, 0, 446, fd)
	if p.open("/tmp/renamed/data", 0, 0) != -13 || p.open("/tmp/out/data", 0, 0) != -13 {
		t.Fatal("layer intersection")
	}
	checkCall(t, p, 4, 63, uint64(readwrite), 0x1300, 4)
}

func TestLandlockNamespaceOperations(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.WriteFile("/tmp/data", nil, 0600); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1200, []byte("/tmp/data\x00"))
	p.Write(0x1300, []byte("/tmp/link\x00"))
	p.Write(0x1400, []byte("/root/link\x00"))
	fd := llCreate(t, p, llMakeReg|llMakeDir|llMakeSym|llMakeFIFO|llRemoveFile|llRead|llRefer, 0, 0)
	llAllow(t, p, fd, "/tmp", llMakeReg|llRefer)
	llAllow(t, p, fd, "/root", llMakeReg|llRefer|llRead)
	checkCall(t, p, 0, 446, fd, 16)
	checkCall(t, p, -13, 34, atCWD, 0x1300, 0755)
	checkCall(t, p, -13, 33, atCWD, 0x1300, vfs.FIFO|0600)
	checkCall(t, p, -13, 36, 0x1200, atCWD, 0x1300)
	checkCall(t, p, -13, 35, atCWD, 0x1200, 0)
	checkCall(t, p, -13, 38, atCWD, 0x1200, atCWD, 0x1400)
	checkCall(t, p, -18, 37, atCWD, 0x1200, atCWD, 0x1400)
	checkCall(t, p, 0, 37, atCWD, 0x1200, atCWD, 0x1300)
	checkCall(t, p, -1, 40, 0, 0x1300, 0)
	checkCall(t, p, 1, 279, 0x1300, 0)
}

func TestLandlockDescriptorSnapshot(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.WriteFile("/tmp/data", []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	fd := llCreate(t, p, llRead|llTruncate, 0, 0)
	llAllow(t, p, fd, "/tmp", llRead)
	checkCall(t, p, 0, 446, fd, 16)
	checkCall(t, p, 1, 23, fd)
	if p.open("/tmp/data", 2, 0) != 2 {
		t.Fatal("open")
	}
	k := restoreIPC(t, p)
	q := k.tasks[p.ID]
	if q.fds[0] != q.fds[1] || !q.NoNewPrivs || !p.landlockTrace(q) || q.Landlock[0].ID != p.Landlock[0].ID {
		t.Fatal("snapshot lost identity")
	}
	llAllow(t, q, 1, "/dev", llRead)
	checkCall(t, q, 0, 57, 0)
	checkCall(t, q, 0, 57, 1)
	checkCall(t, q, -13, 46, 2, 0)
	if q.open("/dev/null", 0, 0) != -13 || q.open("/tmp/data", 0, 0) < 0 {
		t.Fatal("snapshot lost policy")
	}
}

func TestLandlockGuestABI(t *testing.T) {
	// exit(landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION))
	arm := staticELF(t, []uint32{0xd2800000, 0xd2800001, 0xd2800022, 0xd2800008 | 444<<5, 0xd4000001, 0xd2800ba8, 0xd4000001})
	code := []byte{0x31, 0xff, 0x31, 0xf6, 0xba, 1, 0, 0, 0, 0xb8, 0xbc, 1, 0, 0, 0x0f, 5, 0x89, 0xc7, 0xb8, 60, 0, 0, 0, 0x0f, 5}
	x86 := staticELF(t, make([]uint32, (len(code)+3)/4))
	le.PutUint16(x86[18:], uint16(elf.EM_X86_64))
	copy(x86[120:], code)
	for platform, image := range map[string][]byte{"linux/arm64": arm, "linux/amd64": x86} {
		t.Run(platform, func(t *testing.T) {
			files := vfs.New()
			if err := files.WriteFile("/test", image, 0755); err != nil {
				t.Fatal(err)
			}
			k, err := New(t.Context(), files, Options{Platform: platform, CPUs: 1})
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			proc, err := k.Spawn(t.Context(), Command{Path: "/test"})
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Close()
			if status, err := proc.Wait(); err != nil || status != (Exit{ExitCode: 11}) {
				t.Fatalf("exit %+v err %v", status, err)
			}
		})
	}
	args := [6]uint64{1, 2, 3, 4, 5, 6}
	for _, n := range []uint64{444, 445, 446, 459, 460, 461} {
		if got, out := translateX86(n, args); got != n || out != args {
			t.Fatalf("translated %d: %d %v", n, got, out)
		}
	}
}

func TestLandlockInet(t *testing.T) {
	p := notificationTask(t)
	addr := func(port uint16) {
		var b [16]byte
		le.PutUint16(b[:], afInet)
		binary.BigEndian.PutUint16(b[2:], port)
		copy(b[4:], []byte{127, 0, 0, 1})
		p.Write(0x1200, b[:])
	}
	fd := llCreate(t, p, 0, llBindTCP|llBindUDP|llConnectTCP|llConnectUDP, 0)
	llPort(t, p, fd, 12001, llBindTCP|llBindUDP)
	llPort(t, p, fd, 12002, llConnectUDP)
	checkCall(t, p, 0, 446, fd, llNoNewPrivs)
	tcp := socketOp(t, p, 198, afInet, sockStream, 0)
	udp := socketOp(t, p, 198, afInet, sockDgram, 0)
	addr(12002)
	checkCall(t, p, -13, 200, tcp, 0x1200, 16)
	checkCall(t, p, -13, 200, udp, 0x1200, 16)
	checkCall(t, p, -13, 203, tcp, 0x1200, 16)
	// Destination is allowed, but UDP implicit bind to port 0 is denied.
	checkCall(t, p, -13, 203, udp, 0x1200, 16)
	checkCall(t, p, -13, 206, udp, 0x1300, 1, 0, 0x1200, 16)
	addr(12001)
	checkCall(t, p, 0, 200, tcp, 0x1200, 16)
	checkCall(t, p, 0, 200, udp, 0x1200, 16)
	addr(12002)
	checkCall(t, p, 0, 203, udp, 0x1200, 16)
	addr(12003)
	checkCall(t, p, -13, 206, udp, 0x1300, 1, 0, 0x1200, 16)
}

func TestLandlockScope(t *testing.T) {
	p := notificationTask(t)
	other, sibling := ipcPeer(p), ipcPeer(p)
	sibling.Group = p.Group
	for _, name := range []string{"\x00x", "/tmp/unix"} {
		addr := append([]byte{1, 0}, name...)
		other.Write(0x1500, addr)
		s := socketOp(t, other, 198, afUnix, sockDgram, 0)
		defer other.closefd(int(s))
		checkCall(t, other, 0, 200, s, 0x1500, uint64(len(addr)))
	}
	fd := llCreate(t, p, llResolveUnix, 0, llSignalScope|llUnixScope)
	checkCall(t, p, 0, 446, fd, llNoNewPrivs)
	if sibling.NoNewPrivs || len(sibling.Landlock) != 0 {
		t.Fatal("unexpected thread synchronization")
	}
	checkCall(t, p, -1, 129, uint64(other.ID), 0)
	checkCall(t, p, 0, 130, uint64(sibling.ID), 0)
	checkCall(t, p, -1, 117, 16, uint64(other.ID))
	checkCall(t, p, 1, 434, uint64(other.ID))
	checkCall(t, p, -1, 424, 1, 0)
	for name, want := range map[string]int64{"\x00x": -1, "/tmp/unix": -13} {
		addr := append([]byte{1, 0}, name...)
		p.Write(0x1500, addr)
		s := socketOp(t, p, 198, afUnix, sockDgram, 0)
		checkCall(t, p, want, 203, s, 0x1500, uint64(len(addr)))
		checkCall(t, p, want, 206, s, 0x1300, 1, 0, 0x1500, uint64(len(addr)))
	}
	checkCall(t, p, 0, 446, fd, llTSync)
	if !sibling.NoNewPrivs || len(sibling.Landlock) != 2 || sibling.Landlock[1].ID != p.Landlock[1].ID || other.NoNewPrivs {
		t.Fatal("thread group synchronization")
	}
	checkCall(t, sibling, -1, 129, uint64(other.ID), 0)
}

func TestLSMSyscalls(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, -22, 461, 0, 0, 1)
	checkCall(t, p, -14, 461, 0, 0)
	checkCall(t, p, -7, 461, 0, 0x1000)
	if p.Uint64(0x1000) != 24 {
		t.Fatal("wrong module list size")
	}
	checkCall(t, p, -14, 461, 0, 0x1000)
	checkCall(t, p, 3, 461, 0x1100, 0x1000)
	if p.Uint64(0x1100) != 100 || p.Uint64(0x1108) != 110 || p.Uint64(0x1110) != 104 {
		t.Fatal("wrong module IDs")
	}
	checkCall(t, p, -22, 459, 0, 0, 0x1000)
	checkCall(t, p, -22, 459, 100, 0, 0)
	checkCall(t, p, -14, 459, 100, 0, 0x5000)
	checkCall(t, p, -22, 459, 100, 0, 0x1000, 2)
	checkCall(t, p, -22, 459, 100, 0, 0x1000, 1)
	checkCall(t, p, -14, 459, 100, 0x4ff0, 0x1000, 1)
	checkCall(t, p, -22, 459, 100, 0x1200, 0x1000, 1)
	checkCall(t, p, -7, 459, 100, 0, 0x1000)
	if p.Uint64(0x1000) != 48 {
		t.Fatal("short buffer did not report aligned context size")
	}
	checkCall(t, p, 1, 459, 100, 0, 0x1000)
	checkCall(t, p, 1, 459, 100, 0x1200, 0x1000)
	label, ok := p.String(0x1220)
	if !ok || label != "unconfined" || p.Uint64(0x1200) != 104 || p.Uint64(0x1210) != 48 || p.Uint64(0x1218) != 10 {
		t.Fatal("invalid current label")
	}
	checkCall(t, p, -2, 459, 101, 0, 0x1000)
	checkCall(t, p, -2, 459, 104, 0, 0x1000)
	p.words(0x1200, 104, 0, 56, 22)
	p.Write(0x1220, []byte("permprofile unconfined"))
	checkCall(t, p, 0, 460, 100, 0x1200, 56)
	p.words(0x1200, 110, 0, 32, 0)
	checkCall(t, p, -95, 459, 100, 0x1200, 0x1000, 1)
	checkCall(t, p, -22, 460, 100, 0x1200, 32, 1)
	checkCall(t, p, -22, 460, 100, 0x1200, 31)
	checkCall(t, p, -7, 460, 100, 0x1200, 4097)
	checkCall(t, p, -14, 460, 100, 0x4fe0, 33)
	checkCall(t, p, -95, 460, 100, 0x1200, 32)
	for _, pair := range [][2]uint64{{31, 0}, {33, 1}, {32, 1}, {32, ^uint64(0)}} {
		p.words(0x1210, pair[0], pair[1])
		checkCall(t, p, -22, 460, 100, 0x1200, 32)
	}
}

func TestLandlockForkExec(t *testing.T) {
	p := notificationTask(t)
	image := staticELF(t, []uint32{0xd2800000, 0xd2800ba8, 0xd4000001})
	for _, name := range []string{"/tmp/allowed", "/root/denied"} {
		if err := p.FS.WriteFile(name, image, 0755); err != nil {
			t.Fatal(err)
		}
	}
	fd := llCreate(t, p, llRead|llExecute, 0, 0)
	llAllow(t, p, fd, "/tmp", llRead|llExecute)
	checkCall(t, p, 0, 446, fd, llNoNewPrivs)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = p.ID
	p.Stopped = true
	q := p.tasks[int(p.clone(17, 0, 0, 0, 0))]
	if q == nil || q == p || !p.landlockTrace(q) || q.fds[int(fd)] != p.fds[int(fd)] {
		t.Fatal("missing inherited ruleset")
	}
	if err := q.exec("/root/denied", nil, nil); !errors.Is(err, fs.ErrPermission) {
		t.Fatal("restricted executable", err)
	}
	if err := q.exec("/tmp/allowed", nil, nil); err != nil {
		t.Fatal(err)
	}
	if q.fds[int(fd)] != nil || p.fds[int(fd)] == nil || !q.NoNewPrivs || q.open("/root/denied", 0, 0) != -13 {
		t.Fatal("lost policy or wrong close-on-exec")
	}
}

func TestLandlockIndirectAccess(t *testing.T) {
	p := notificationTask(t)
	if err := p.FS.WriteFile("/tmp/data", []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if fd := p.newFanGroup(2, 0); fd != 0 {
		t.Fatal("classic group", fd)
	}
	p.Write(0x1000, []byte("/tmp/data\x00"))
	checkCall(t, p, 0, 263, 0, 1, inOpen, atCWD, 0x1000)
	other := ipcPeer(p)
	otherFD := other.open("/tmp/data", 0, 0)
	if otherFD != 0 {
		t.Fatal("preopen", otherFD)
	}
	defer other.closefd(0)
	fd := llCreate(t, p, llRead|llReadDir|llIoctl, 0, 0)
	checkCall(t, p, 0, 446, fd, llNoNewPrivs)
	checkCall(t, p, fanRecord, 63, 0, 0x1300, fanRecord)
	if int32(p.Uint64(0x1310)) != -1 {
		t.Fatal("unexpected fanotify fd")
	}
	if p.open("/proc/2/fd/0", 0x200000, 0) != -13 {
		t.Fatal("foreign fd")
	}
	if p.open("/tmp/data", 0x200000, 0) != 2 || p.open("/tmp", 0x200000, 0) != 3 {
		t.Fatal("O_PATH open")
	}
	checkCall(t, p, -9, 63, 2, 0x1300, 1)
	checkCall(t, p, -9, 25, 2, 4, 0)
	checkCall(t, p, -9, 222, 0, 4096, 1, 2, 2, 0)
	checkCall(t, p, -9, 61, 3, 0x1400, 128)
	if p.open("/dev/null", 1, 0) != 4 {
		t.Fatal("device")
	}
	checkCall(t, p, -13, 29, 4, 0x541b, 0x1400)
	checkCall(t, p, 0, 29, 4, 0x5421, 0x1400)
}

func TestLandlockWhiteout(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1200, []byte("/tmp/node\x00"))
	p.Write(0x1300, []byte("/tmp/link\x00"))
	p.Write(0x1400, []byte("/root/node\x00"))
	p.Write(0x1500, []byte("/root/fifo\x00"))
	p.Write(0x1600, []byte("/tmp/fifo\x00"))
	fd := llCreate(t, p, llMakeReg|llMakeChar|llRefer, 0, 0)
	llAllow(t, p, fd, "/tmp", llMakeReg|llRefer)
	llAllow(t, p, fd, "/root", llMakeChar|llRefer)
	checkCall(t, p, 0, 446, fd, 16)
	checkCall(t, p, -13, 33, atCWD, 0x1400, 0020000, 0)
	checkCall(t, p, 0, 33, atCWD, 0x1200, 0020000, 0)
	checkCall(t, p, 0, 37, atCWD, 0x1200, atCWD, 0x1300)
	checkCall(t, p, -13, 37, atCWD, 0x1200, atCWD, 0x1400)
	checkCall(t, p, 0, 33, atCWD, 0x1500, vfs.FIFO|0600)
	checkCall(t, p, -13, 276, atCWD, 0x1500, atCWD, 0x1600, vfs.RenameWhiteout)
	checkCall(t, p, 0, 276, atCWD, 0x1500, atCWD, 0x1600, 0)
}

func TestLandlockDisconnectedParent(t *testing.T) {
	p := notificationTask(t)
	for _, name := range []string{"/tmp/tree/sub", "/tmp/mount/bind", "/tmp/outside"} {
		if err := p.FS.MkdirAll(name, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.FS.MountGuest(vfs.GuestMount{Source: "/tmp/tree", Target: "/tmp/mount/bind", Type: "bind"}); err != nil {
		t.Fatal(err)
	}
	fd := p.open("/tmp/mount/bind/sub", 0x200000, 0)
	if fd < 0 {
		t.Fatal(fd)
	}
	if err := p.FS.Rename("/tmp/tree/sub", "/tmp/outside/sub"); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.WriteFile("/tmp/outside/sub/data", nil, 0600); err != nil {
		t.Fatal(err)
	}
	rules := llCreate(t, p, llMakeReg|llRefer, 0, 0)
	llAllow(t, p, rules, "/tmp/mount", llMakeReg)
	llAllow(t, p, rules, "/tmp/outside", llRefer)
	checkCall(t, p, 0, 446, rules, 16)
	p.Write(0x1200, []byte("data\x00"))
	p.Write(0x1300, []byte("link\x00"))
	checkCall(t, p, 0, 37, uint64(fd), 0x1200, uint64(fd), 0x1300)
	p.Write(0x1400, []byte("/tmp/outside/sub/other\x00"))
	checkCall(t, p, -13, 37, uint64(fd), 0x1200, uint64(fd), 0x1400)
}
