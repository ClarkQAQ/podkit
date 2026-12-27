package linux

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"syscall"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func staticELF(t *testing.T, code []uint32) []byte {
	t.Helper()
	const base = 0x400000
	const header = 64 + 56
	const message = "ok\n"
	h := elf.Header64{
		Ident: [16]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1},
		Type:  uint16(elf.ET_EXEC), Machine: uint16(elf.EM_AARCH64), Version: 1,
		Entry: base + header, Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: 1,
	}
	n := uint64(header + len(code)*4 + len(message))
	p := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Vaddr: base, Filesz: n, Memsz: n, Align: 4096}
	var buf bytes.Buffer
	for _, part := range []any{h, p, code} {
		if err := binary.Write(&buf, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	buf.WriteString(message)
	return buf.Bytes()
}

func TestStaticELF(t *testing.T) {
	// The loop calculates the length for write(1,"ok\n",3), then exit(7).
	hello := []uint32{
		0xd2800063, 0x91000442, 0xf1000463, 0x54ffffc1,
		0xd2800020, 0x100000c1, 0xd2800808, 0xd4000001,
		0xd28000e0, 0xd2800ba8, 0xd4000001,
	}
	for _, mode := range []string{"jit", "interpreter"} {
		t.Run(mode, func(t *testing.T) {
			fs := vfs.New()
			k, err := New(t.Context(), fs, Options{Interpret: mode == "interpreter"})
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			for _, tc := range []struct {
				name   string
				code   []uint32
				out    string
				status Exit
				err    error
			}{
				{"write", hello, "ok\n", Exit{ExitCode: 7}, nil},
				{"undefined", []uint32{0}, "", Exit{ExitCode: 132, Signal: 4}, arm64.ErrIllegal},
				{"breakpoint", []uint32{0xd4200000}, "", Exit{ExitCode: 133, Signal: 5}, arm64.ErrBreakpoint},
				{"unmapped-load", []uint32{0xf9400001}, "", Exit{ExitCode: 139, Signal: 11}, arm64.ErrFault},
				{"unmapped-jump", []uint32{0xd61f0000}, "", Exit{ExitCode: 139, Signal: 11}, arm64.ErrFault},
				{"text-store", []uint32{0x10000001, 0xf9000020}, "", Exit{ExitCode: 139, Signal: 11}, arm64.ErrFault},
			} {
				t.Run(tc.name, func(t *testing.T) {
					path := "/" + tc.name
					if err := fs.WriteFile(path, staticELF(t, tc.code), 0755); err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					defer cancel()
					p, err := k.Spawn(ctx, Command{Path: path})
					if err != nil {
						t.Fatal(err)
					}
					defer p.Close()
					p.Stdin.Close()
					status, err := p.Wait()
					if status != tc.status || !errors.Is(err, tc.err) {
						t.Fatalf("exit %+v err %v", status, err)
					}
					out, err := io.ReadAll(p.Stdout)
					if err != nil || string(out) != tc.out {
						t.Fatalf("stdout %q err %v", out, err)
					}
					stderr, err := io.ReadAll(p.Stderr)
					if err != nil || len(stderr) != 0 {
						t.Fatalf("stderr %q err %v", stderr, err)
					}
				})
			}
			s := k.Stats()
			if (mode == "jit") != (s.Blocks > 0 && s.Native > 0) || s.Interpreted == 0 {
				t.Fatalf("execution counts %+v", s)
			}
			wrong := staticELF(t, hello)
			binary.LittleEndian.PutUint16(wrong[18:], uint16(elf.EM_X86_64))
			for _, data := range [][]byte{wrong, wrong[:16], []byte("invalid")} {
				if err := fs.WriteFile("/bad", data, 0755); err != nil {
					t.Fatal(err)
				}
				if _, err := k.Spawn(t.Context(), Command{Path: "/bad"}); !errors.Is(err, syscall.ENOEXEC) {
					t.Fatalf("bad ELF: %v", err)
				}
			}
		})
	}
}

func TestExecReusesCodeByContent(t *testing.T) {
	fs := vfs.New()
	k, err := New(t.Context(), fs, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	// Each replacement occupies the same virtual address and has the same length.
	for i, tc := range []struct{ code, compiled int }{{7, 1}, {7, 1}, {8, 2}, {7, 2}} {
		program := staticELF(t, []uint32{0xd2800000 | uint32(tc.code)<<5, 0xd2800ba8, 0xd4000001})
		if err := fs.WriteFile("/exit", program, 0755); err != nil {
			t.Fatal(err)
		}
		p, err := k.Spawn(t.Context(), Command{Path: "/exit"})
		if err != nil {
			t.Fatal(err)
		}
		p.Stdin.Close()
		status, err := p.Wait()
		p.Close()
		stats := k.Stats()
		if err != nil || status.ExitCode != tc.code || stats.Compiled != uint64(tc.compiled) || stats.Native != uint64(2*(i+1)) {
			t.Fatalf("exec %d exit %+v err %v stats %+v", i, status, err, stats)
		}
	}
}

func TestARM64FaultHandlerReturn(t *testing.T) {
	for _, interpret := range []bool{false, true} {
		fs := vfs.New()
		k, err := New(t.Context(), fs, Options{Interpret: interpret})
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		for _, tc := range []struct {
			op  uint32
			sig int
		}{{0xd4200000, 5}, {0xf9400001, 11}, {0, 4}} {
			// rt_sigaction, trap, then exit with the signal number saved by the handler.
			code := []uint32{
				0xd2800000 | uint32(tc.sig)<<5, 0x100001e1, 0xd2800002, 0xd2800103,
				0xd28010c8, 0xd4000001, tc.op, 0xd2800ba8, 0xd4000001,
				0xf9005c40,                         // str x0, [x2, #184] (saved x0)
				0xf940dc43, 0x91001063, 0xf900dc43, // advance saved PC by 4
				0xd65f03c0, 0, 0,
				0x40009c, 0, 4, 0, 0, 0, 0, 0, // handler at word 9, SA_SIGINFO
			}
			if err := fs.WriteFile("/trap", staticELF(t, code), 0755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			p, err := k.Spawn(ctx, Command{Path: "/trap"})
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			p.Stdin.Close()
			exit, err := p.Wait()
			cancel()
			if err != nil || exit != (Exit{ExitCode: tc.sig}) {
				t.Fatalf("interpret=%v op=%#x: exit %+v, err %v", interpret, tc.op, exit, err)
			}
		}
	}
}
