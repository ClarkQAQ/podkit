package linux

import (
	"bytes"
	"debug/elf"
	"errors"
	"io"
	"runtime"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func TestX86StaticELF(t *testing.T) {
	// Unaligned entry, a loop, RIP-relative write and a nonzero exit code.
	code := []byte{
		0x90, 0xb9, 0x80, 0, 0, 0, 0xff, 0xc9, 0x75, 0xfc,
		0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xba, 3, 0, 0, 0,
		0x48, 0x8d, 0x35, 14, 0, 0, 0, 0x0f, 5,
		0xb8, 60, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0x0f, 5,
	}
	image := staticELF(t, make([]uint32, (len(code)+3)/4))
	copy(image[120:], code)
	copy(image[120+len(code):], "ok\n")
	le.PutUint16(image[18:], uint16(elf.EM_X86_64))
	le.PutUint64(image[24:], 0x400079)
	for _, interpret := range []bool{false, true} {
		fs := vfs.New()
		if err := fs.WriteFile("/hello", image, 0755); err != nil {
			t.Fatal(err)
		}
		if err := fs.WriteFile("/arm", staticELF(t, []uint32{0}), 0755); err != nil {
			t.Fatal(err)
		}
		k, err := New(t.Context(), fs, Options{Platform: "linux/amd64", CPUs: 1, Interpret: interpret})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { k.Close() })
		if _, err = k.Spawn(t.Context(), Command{Path: "/arm"}); err == nil {
			t.Fatal("accepted aarch64 ELF")
		}
		var native uint64
		for j := range 3 {
			p, err := k.Spawn(t.Context(), Command{Path: "/hello"})
			if err != nil {
				t.Fatal(err)
			}
			status, err := p.Wait()
			out, _ := io.ReadAll(p.Stdout)
			p.Close()
			if err != nil || status.ExitCode != 7 || string(out) != "ok\n" {
				t.Fatalf("run %d: %q %+v %v", j, out, status, err)
			}
			st := k.Stats()
			if interpret {
				if st.Native != 0 || st.Compiled != 0 {
					t.Fatalf("interpreter run %d: %+v", j, st)
				}
				continue
			}
			// The loop is hot on the first run. On arm64 the entry and
			// both syscall prefixes become hot on the second run.
			want := uint64(1)
			if runtime.GOARCH == "arm64" && j > 0 {
				want = 4
			}
			if st.Native <= native || st.Compiled != want {
				t.Fatalf("JIT run %d: %+v, want %d compiled blocks", j, st, want)
			}
			native = st.Native
		}
	}
}

func TestX86SyscallLayouts(t *testing.T) {
	k := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1})
	p := k.tasks[1]
	const base = 4096
	if got := p.syscall(226, [6]uint64{base + 1, 4096, 1}); got != -22 {
		t.Fatalf("unaligned mprotect: %d", got)
	}
	if got := p.syscall(226, [6]uint64{base, 0, 1}); got != 0 {
		t.Fatalf("empty mprotect: %d", got)
	}
	for _, v := range []struct {
		n, call    uint64
		args, want [6]uint64
	}{
		{2, 56, [6]uint64{42, 0x30000, 0644}, [6]uint64{atCWD, 42, 0xc000, 0644}},
		{56, 220, [6]uint64{1, 2, 3, 4, 5}, [6]uint64{1, 2, 3, 5, 4}},
		{4, 79, [6]uint64{1, 2}, [6]uint64{atCWD, 1, 2}},
		{6, 79, [6]uint64{1, 2}, [6]uint64{atCWD, 1, 2, 256}},
		{206, 0, [6]uint64{1, 2}, [6]uint64{1, 2}},
		{472, 472, [6]uint64{11}, [6]uint64{11}},
	} {
		n, params := translateX86(v.n, v.args)
		if n != v.call || params != v.want {
			t.Fatalf("%d became %d %x", v.n, n, params)
		}
	}
	if p.legacyX86(158, [6]uint64{0x1002, 0x12345}) != 0 || p.legacyX86(158, [6]uint64{0x1003, base}) != 0 || p.Uint64(base) != 0x12345 {
		t.Fatal("arch_prctl FS")
	}
	if p.legacyX86(37, [6]uint64{3}) != 0 || p.legacyX86(37, [6]uint64{}) != 3 {
		t.Fatal("alarm")
	}
	if p.legacyX86(7, [6]uint64{}) != 0 {
		t.Fatal("poll timeout")
	}
	if p.stat(base, vfs.Info{Mode: 0100755, Nlink: 2, UID: 5, GID: 6, Size: 7}) != 0 || p.Uint64(base+16) != 2 || p.Uint64(base+24) != 5<<32|0100755 || p.Uint64(base+32) != 6 || p.Uint64(base+48) != 7 {
		t.Fatal("stat layout")
	}
}

func TestX86SignalFrame(t *testing.T) {
	k := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1})
	p := k.tasks[1]
	c := p.X86
	c.R[4], c.RIP, c.RFLAGS, c.R[0] = 8192, 217, 0x602, 1234
	c.XMM[15][6] = 42
	c.MXCSR = 0x1f80
	p.syncX86()
	p.Mask = 2
	p.deliverX86(10, signalInfo{PID: 5}, [4]uint64{123, 0x4000004, 4321}, 8192)
	if p.Exited || c.R[4]%16 != 8 || p.Uint64(c.R[4]) != 4321 || c.R[7] != 10 || c.R[4]+8 != c.R[2] || p.Uint64(c.R[2]+168) != 217 {
		t.Fatalf("bad frame %+v", c)
	}
	c.XMM[15][6] = 0
	p.Put64(c.R[2]+168, 222)
	p.Put64(c.R[2]+296, 0x10)
	c.R[4] += 8
	if p.sigreturnX86() != resume || p.PC != 222 || p.Mask != 16 || c.R[0] != 1234 || c.R[4] != 8192 || c.XMM[15][6] != 42 || c.RFLAGS != 0x602 {
		t.Fatalf("restore %+v", c)
	}
}

func TestX86RepeatRestart(t *testing.T) {
	m := memory.New(1)
	m.Map(0, 4096, 5, false)
	m.Load(0, []byte{0xf3, 0xaa})
	m.Map(4096, 4096, 3, false)
	c := x86.CPU{}
	c.R[0], c.R[1], c.R[7] = 33, 48, 8192-32
	for _, budget := range []int{8, 24} {
		if n, err := c.StepBudget(m, budget); n != budget || err != nil || c.RIP != 0 {
			t.Fatalf("%d %v", n, err)
		}
	}
	if _, err := c.StepBudget(m, 1024); !errors.Is(err, x86.ErrFault) || c.R[1] != 16 || c.R[7] != 8192 {
		t.Fatal("REP fault not restartable")
	}
	data := make([]byte, 32)
	if !m.Read(8192-32, data) || !bytes.Equal(data, bytes.Repeat([]byte{33}, 32)) {
		t.Fatal("incorrect partial REP")
	}
}

func TestX86LowMapping(t *testing.T) {
	const (
		low   = 1 << 30
		high  = 1 << 31
		page  = memory.PageSize
		flags = 0x22 | 0x40 // anonymous private MAP_32BIT
	)
	p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1}).tasks[1]
	next := p.Next
	checkCall(t, p, low, 222, 0, page, 0, flags)
	checkCall(t, p, low+page, 222, high-page, page+1, 3, flags)
	checkCall(t, p, high-page, 222, high-page, page, 3, flags)
	checkCall(t, p, high, 222, high, page, 3, flags|16)
	checkCall(t, p, -17, 222, high, page, 3, flags|0x100000)
	checkCall(t, p, -22, 222, high+1, page, 3, flags|0x100000)
	checkCall(t, p, -12, 222, 0, high-low, 0, flags)
	checkCall(t, p, int64(next), 222, 0, page, 3, 0x22)
	arm := cpuGroup(t, Options{Platform: "linux/arm64", CPUs: 1}).tasks[1]
	checkCall(t, arm, int64(arm.Next), 222, 0, page, 3, flags)
}

func TestX86FilesystemQueries(t *testing.T) {
	p := cpuGroup(t, Options{Platform: "linux/amd64", CPUs: 1}).tasks[1]
	const buf, ref = 4096, 4352
	call := func(n, a, b, c uint64, want int64) {
		t.Helper()
		if got := p.legacyX86(n, [6]uint64{a, b, c}); got != want {
			t.Fatalf("syscall %d(%d,%d,%d) got %d want %d", n, a, b, c, got, want)
		}
	}
	call(139, 3, 0, 0, int64(len(filesystemTypes)))
	for j, name := range filesystemTypes {
		call(139, 2, uint64(j), buf, 0)
		if got, ok := p.String(buf); !ok || got != name {
			t.Fatal(name, got)
		}
		call(139, 1, buf, 0, int64(j))
	}
	call(139, 2, 999, buf, -22)
	call(139, 2, 0, 8192, -14)
	call(139, 1, 8192, 0, -14)
	p.Write(buf, []byte("/\x00"))
	checkCall(t, p, 0, 43, buf, ref)
	p.Put64(buf+32, 123)
	call(136, 1, buf, 0, 0)
	if p.Uint64(buf) != p.Uint64(ref+24) || p.Uint64(buf+8) != p.Uint64(ref+48) || p.Uint64(buf+32) != 123 {
		t.Fatal("ustat layout or free counts")
	}
	call(136, 1, 8192, 0, -14)
	call(136, 99, buf, 0, -22)
}

func TestX86LegacyFileErrors(t *testing.T) {
	p := notificationTask(t)
	p.Platform = "linux/amd64"
	if err := p.FS.Mkdir("/legacy", 0700); err != nil {
		t.Fatal(err)
	}
	if err := p.FS.Symlink("target", "/legacy/link"); err != nil {
		t.Fatal(err)
	}
	p.Write(0x1000, []byte("/legacy\x00"))
	p.Write(0x1100, []byte("/legacy/link\x00"))
	for _, tc := range []struct {
		num  uint64
		args [6]uint64
		want int64
	}{
		{84, [6]uint64{0x1000}, -39},
		{89, [6]uint64{0x1100, 0x1200, 0}, -22},
		{89, [6]uint64{0x1100, 0x1200, 1<<32 | 2}, 2},
	} {
		call, args := translateX86(tc.num, tc.args)
		checkCall(t, p, tc.want, call, args[:]...)
	}
}
