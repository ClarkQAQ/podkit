package elf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func loadAlpine(t *testing.T) *vfs.FS {
	t.Helper()
	fs, err := vfs.Load(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs.Close() })
	return fs
}

func TestInterpreterAlignment(t *testing.T) {
	fs := loadAlpine(t)
	data, err := fs.ReadFile("/lib/ld-musl-aarch64.so.1")
	if err != nil {
		t.Fatal(err)
	}
	check := func(image []byte, want uint64) {
		t.Helper()
		seg, err := mapELF(memory.New(64), image, interpreterBase, false, elf.EM_AARCH64)
		if err != nil || seg.base != want {
			t.Fatalf("interpreter base %#x, want %#x, err %v", seg.base, want, err)
		}
	}
	check(data, interpreterBase+mappingOffset)
	image := bytes.Clone(data)
	le := binary.LittleEndian
	offset := le.Uint64(image[32:])
	size := uint64(le.Uint16(image[54:]))
	for range le.Uint16(image[56:]) {
		if elf.ProgType(le.Uint32(image[offset:])) == elf.PT_LOAD {
			le.PutUint64(image[offset+48:], 2<<20)
		}
		offset += size
	}
	check(image, interpreterBase)
}

func TestDynamicImage(t *testing.T) {
	fs := loadAlpine(t)
	cfg := Config{Path: "/bin/busybox", Args: []string{"busybox", "true"}, Env: []string{"HOME=/home/user"}, File: fs.ReadFile, MemoryMiB: 64, UID: 1000, GID: 1001}
	img, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if img.SP&15 != 0 || img.Path != cfg.Path || img.Space.Brk != img.Space.Heap {
		t.Fatalf("image %+v", img)
	}
	argv := func(index int) uint64 { return img.Space.Uint64(img.SP + 8*uint64(index)) }
	str := func(addr uint64) string {
		s, ok := img.Space.String(addr)
		if !ok {
			t.Fatalf("invalid string at %#x", addr)
		}
		return s
	}
	if argv(0) != 2 || str(argv(1)) != "busybox" || str(argv(2)) != "true" || argv(3) != 0 || str(argv(4)) != "HOME=/home/user" || argv(5) != 0 {
		t.Fatal("wrong arguments or environment")
	}
	aux := make(map[uint64]uint64)
	for i := 6; argv(i) != 0; i += 2 {
		if i >= 128 {
			t.Fatal("unterminated auxv")
		}
		aux[argv(i)] = argv(i + 1)
	}
	data, err := fs.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != elf.ET_DYN || aux[7] == 0 || img.PC == aux[9] {
		t.Fatal("expected a PIE executable with a dynamic loader")
	}
	base := aux[9] - f.Entry
	if aux[3] != base+binary.LittleEndian.Uint64(data[32:]) || aux[4] != 56 || aux[5] != uint64(len(f.Progs)) || aux[6] != memory.PageSize ||
		aux[11] != 1000 || aux[12] != 1000 || aux[13] != 1001 || aux[14] != 1001 || str(aux[15]) != "aarch64" || aux[27] != 28 || aux[28] != 32 || str(aux[31]) != cfg.Path {
		t.Fatalf("auxiliary vector: %v", aux)
	}
	var random [16]byte
	if !img.Space.Read(aux[25], random[:]) || random == [16]byte{} {
		t.Fatal("missing AT_RANDOM")
	}
	if _, ok := img.Space.Fetch(img.SP); ok {
		t.Fatal("unexpected executable stack")
	}
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			name := string(data[p.Off : p.Off+p.Filesz-1])
			loader, err := fs.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if img.PC != aux[7]+binary.LittleEndian.Uint64(loader[24:]) {
				t.Fatal("unexpected loader entry")
			}
		case elf.PT_LOAD:
			page := img.Space.PageAt(base + p.Vaddr)
			if page == nil || (page.Prot&memory.Exec != 0) != (p.Flags&elf.PF_X != 0) || (page.Prot&memory.Write != 0) != (p.Flags&elf.PF_W != 0) {
				t.Fatalf("wrong protection for %#x", p.Vaddr)
			}
			if p.Memsz > p.Filesz {
				bss := make([]byte, p.Memsz-p.Filesz)
				if !img.Space.Read(base+p.Vaddr+p.Filesz, bss) || !bytes.Equal(bss, make([]byte, len(bss))) {
					t.Fatal("nonzero BSS")
				}
			}
		}
	}
}

func TestInvalidImages(t *testing.T) {
	fs := loadAlpine(t)
	data, err := fs.ReadFile("/bin/busybox")
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	phoff := binary.LittleEndian.Uint64(data[32:])
	var load, interp uint64
	for i, p := range f.Progs {
		if p.Type == elf.PT_LOAD && load == 0 {
			load = phoff + 56*uint64(i)
		}
		if p.Type == elf.PT_INTERP {
			interp = p.Off + p.Filesz - 1
		}
	}
	le := binary.LittleEndian
	for _, tc := range []struct {
		name   string
		modify func([]byte)
	}{
		{"invalid-magic", func(b []byte) { b[0] = 0 }},
		{"ELF32", func(b []byte) { b[4] = 1 }},
		{"big-endian", func(b []byte) { b[5] = 2 }},
		{"relocatable", func(b []byte) { le.PutUint16(b[16:], uint16(elf.ET_REL)) }},
		{"amd64", func(b []byte) { le.PutUint16(b[18:], uint16(elf.EM_X86_64)) }},
		{"entry-overflow", func(b []byte) { le.PutUint64(b[24:], ^uint64(0)) }},
		{"out-of-file", func(b []byte) { le.PutUint64(b[load+8:], uint64(len(data))+1) }},
		{"misaligned", func(b []byte) { le.PutUint64(b[load+16:], 1) }},
		{"segment-overflow", func(b []byte) { le.PutUint64(b[load+16:], memory.Limit-memory.PageSize) }},
		{"truncated-memory", func(b []byte) { le.PutUint64(b[load+40:], 1) }},
		{"unterminated-interpreter", func(b []byte) { b[interp] = 'x' }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := bytes.Clone(data)
			tc.modify(b)
			if _, err := mapELF(memory.New(64), b, 0x40000000, false, elf.EM_AARCH64); !errors.Is(err, syscall.ENOEXEC) {
				t.Fatalf("expected ENOEXEC, got %v", err)
			}
		})
	}
}

func TestScriptAndStackErrors(t *testing.T) {
	fs := loadAlpine(t)
	cfg := Config{Path: "/script", File: fs.ReadFile, MemoryMiB: 64}
	if err := fs.WriteFile(cfg.Path, []byte("#!/bin/sh -e\n"), 0755); err != nil {
		t.Fatal(err)
	}
	img, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if img.Path != "/bin/sh" || img.Space.Uint64(img.SP) != 3 {
		t.Fatal("wrong script arguments")
	}
	for i, want := range []string{"/bin/sh", "-e", "/script"} {
		s, ok := img.Space.String(img.Space.Uint64(img.SP + uint64(i+1)*8))
		if !ok || s != want {
			t.Fatalf("argv[%d]=%q", i, s)
		}
	}
	for script, expect := range map[string]error{"#!\n": syscall.ENOEXEC, "#!/script": syscall.ELOOP, "#!/missing": syscall.ENOENT} {
		if err := fs.WriteFile(cfg.Path, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(cfg); !errors.Is(err, expect) {
			t.Errorf("%q: %v", script, err)
		}
	}
	cfg.Path = "/bin/busybox"
	cfg.Args = []string{"busybox", strings.Repeat("x", 8<<20)}
	if _, err := Load(cfg); !errors.Is(err, syscall.E2BIG) {
		t.Fatalf("oversized argument: %v", err)
	}
}

func TestLoaderSharesOnlyImmutableImagePages(t *testing.T) {
	fs := loadAlpine(t)
	cfg := Config{Path: "/bin/true", Executable: fs.Executable, MemoryMiB: 64}
	var loader Loader
	load := func() Image {
		t.Helper()
		img, err := loader.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	first := load()
	cfg.Path = "/bin/sh"
	second := load()
	page := memory.Down(first.PC)
	if len(loader.images) != 1 || first.PC != second.PC || first.Space.PageAt(page).Data != second.Space.PageAt(page).Data {
		t.Fatal("aliases of an immutable image did not reuse executable pages")
	}
	for _, img := range []Image{first, second} {
		if name, ok := img.Space.String(img.Space.Uint64(img.SP + 8)); !ok || name != img.Path {
			t.Fatalf("wrong argv[0] %q for %s", name, img.Path)
		}
	}
	op, ok := first.Space.Fetch(first.PC)
	if !ok || !first.Space.Protect(page, memory.PageSize, memory.Read|memory.Write|memory.Exec) || !first.Space.Put32(first.PC, ^op) {
		t.Fatal("cannot write private code page")
	}
	if !first.Space.Put64(first.SP, 99) {
		t.Fatal("cannot write private stack")
	}
	for _, img := range []Image{second, load()} {
		if got, ok := img.Space.Fetch(img.PC); !ok || got != op || img.Space.Put32(img.PC, op) || img.Space.Uint64(img.SP) != 1 {
			t.Fatal("private data or permissions leaked into a different image")
		}
	}
	cfg.MemoryMiB = 1
	if _, err := loader.Load(cfg); !errors.Is(err, syscall.ENOMEM) {
		t.Fatalf("cache ignored new memory limit: %v", err)
	}
}

func TestLoaderRechecksFiles(t *testing.T) {
	for _, name := range []string{"/bin/busybox", "/lib/ld-musl-aarch64.so.1"} {
		t.Run(name, func(t *testing.T) {
			fs := loadAlpine(t)
			cfg := Config{Path: "/bin/true", Executable: fs.Executable, MemoryMiB: 64}
			var loader Loader
			if _, err := loader.Load(cfg); err != nil {
				t.Fatal(err)
			}
			n, err := fs.Open(name, 2, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			if err := n.Chmod(0644); err != nil {
				t.Fatal(err)
			}
			if _, err := loader.Load(cfg); !errors.Is(err, syscall.EACCES) {
				t.Fatalf("cached revoked executable: %v", err)
			}
			if err := n.Chmod(0755); err != nil {
				t.Fatal(err)
			}
			p, err := n.SharedPage(0)
			if err != nil {
				t.Fatal(err)
			}
			p[0] = 0
			if _, err := loader.Load(cfg); !errors.Is(err, syscall.ENOEXEC) {
				t.Fatalf("cached changed executable: %v", err)
			}
		})
	}
}

func TestInitialStackAcrossPages(t *testing.T) {
	fs := loadAlpine(t)
	cfg := Config{Path: "/bin/true", Executable: fs.Executable, MemoryMiB: 64}
	cfg.Args = make([]string, memory.PageSize/8+1)
	cfg.Args[0], cfg.Args[1] = cfg.Path, strings.Repeat("x", memory.PageSize+25)
	cfg.Args[len(cfg.Args)-1] = "last"
	cfg.Env = []string{"KEY=value", ""}
	var loader Loader
	for range 2 {
		img, err := loader.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		m := img.Space
		if img.SP&15 != 0 || m.Uint64(img.SP) != uint64(len(cfg.Args)) {
			t.Fatal("bad stack alignment or argc")
		}
		ptr := img.SP + 8
		for _, group := range [][]string{cfg.Args, cfg.Env} {
			for i, want := range group {
				at := m.Uint64(ptr)
				if got, ok := m.String(at); !ok || got != want {
					t.Fatalf("bad stack string %d at %#x", i, at)
				}
				if !m.Write(at, []byte{0xff}) {
					t.Fatal("cannot overwrite stack")
				}
				ptr += 8
			}
			if m.Uint64(ptr) != 0 {
				t.Fatal("missing NULL terminator")
			}
			ptr += 8
		}
		if m.Uint64(ptr) != 3 || m.Uint64(ptr+8) == 0 {
			t.Fatal("missing auxiliary vector")
		}
		m.Release()
	}
}

func TestX86DynamicImage(t *testing.T) {
	disk, err := vfs.Load(testguest.RootFSFor(t, "amd64"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	cfg := Config{AMD64: true, File: disk.ReadFile, Path: "/bin/busybox", Args: []string{"busybox"}, MemoryMiB: 32}
	img, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Space.Release()
	if img.SP&15 != 0 {
		t.Fatalf("stack %#x", img.SP)
	}
	var platform string
	for a := img.SP + 32; ; a += 16 {
		key, val := img.Space.Uint64(a), img.Space.Uint64(a+8)
		if key == 0 {
			break
		}
		if key == 15 {
			platform, _ = img.Space.String(val)
		}
	}
	if platform != "x86_64" {
		t.Fatalf("AT_PLATFORM %q", platform)
	}
	arm := loadAlpine(t)
	cfg.File = func(name string) ([]byte, error) {
		if name != "/bin/busybox" {
			return arm.ReadFile("/lib/ld-musl-aarch64.so.1")
		}
		return disk.ReadFile(name)
	}
	if _, err := Load(cfg); !errors.Is(err, syscall.ENOEXEC) {
		t.Fatalf("accepted ARM interpreter: %v", err)
	}
}
