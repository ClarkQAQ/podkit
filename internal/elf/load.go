// Package elf constructs a Linux arm64 or amd64 process image in guest memory.
package elf

import (
	"bytes"
	"crypto/rand"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"strings"
	"syscall"
)

type Image struct {
	Auxv   []byte
	Space  *memory.Space
	PC, SP uint64
	Path   string
}

type segmentMap struct {
	entry, base, phdr, phnum, phent, end uint64
	interp                               string
}

// Start the interpreter and mmap arena half a translation table away
// from the PIE. Equally aligned images otherwise evict each other's pages.
const (
	interpreterBase = 0x7f00000000
	mappingOffset   = 128 * memory.PageSize
)

func mapELF(m *memory.Space, data []byte, base uint64, immutable bool, machine elf.Machine) (segmentMap, error) {
	var out segmentMap
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Machine != machine || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
		return out, syscall.ENOEXEC
	}
	if f.Type == elf.ET_EXEC {
		base = 0
	} else if base == interpreterBase {
		base += mappingOffset
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Align > mappingOffset {
				base = interpreterBase
				break
			}
		}
	}
	phoff := binary.LittleEndian.Uint64(data[32:])
	out.base = base
	out.entry = base + f.Entry
	out.phnum = uint64(len(f.Progs))
	out.phent = uint64(binary.LittleEndian.Uint16(data[54:]))
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD && p.Type != elf.PT_INTERP {
			continue
		}
		if p.Off > uint64(len(data)) || p.Filesz > uint64(len(data))-p.Off {
			return out, syscall.ENOEXEC
		}
		if p.Type == elf.PT_INTERP {
			name := data[p.Off : p.Off+p.Filesz]
			if len(name) < 2 || name[len(name)-1] != 0 || out.interp != "" {
				return out, syscall.ENOEXEC
			}
			out.interp = string(name[:len(name)-1])
			continue
		}
		if p.Memsz == 0 && p.Filesz == 0 {
			continue
		}
		if p.Vaddr >= memory.Limit || p.Filesz > p.Memsz || !memory.Valid(base+p.Vaddr, p.Memsz) || (p.Off^p.Vaddr)&memory.Mask != 0 {
			return out, syscall.ENOEXEC
		}
		va := base + p.Vaddr
		lo, hi := memory.Down(va), memory.Up(va+p.Memsz)
		prot := uint8(p.Flags&2 | (p.Flags&4)>>2 | (p.Flags&1)<<2)
		image := data[memory.Down(p.Off) : p.Off+p.Filesz]
		var mapped bool
		if immutable {
			mapped = m.MapImage(lo, hi-lo, prot, image)
		} else {
			mapped = m.Map(lo, hi-lo, prot, false) && m.Load(lo, image)
		}
		if !mapped {
			return out, syscall.ENOMEM
		}
		if p.Off <= phoff && phoff < p.Off+p.Filesz {
			out.phdr = va + phoff - p.Off
		}
		out.end = max(out.end, hi)
	}
	if _, ok := m.FetchByte(out.entry); !ok || f.Entry >= memory.Limit || machine == elf.EM_AARCH64 && out.entry&3 != 0 {
		return out, syscall.ENOEXEC
	}
	return out, nil
}

type Config struct {
	AMD64 bool
	// Executable may return an immutable file identity for reuse by Loader.
	// File is used for sources without stable identities.
	Executable func(string) ([]byte, uint64, error)
	File       func(string) ([]byte, error)
	Path       string
	Args, Env  []string
	UID, GID   uint32
	MemoryMiB  int
}

type identity struct {
	inode uint64
	size  int
}

type template struct {
	machine  elf.Machine
	exe, ld  identity
	main     segmentMap
	pc, base uint64
	space    *memory.Space
}

// Loader belongs to one guest filesystem. Calls are serialized by the guest
// scheduler. Cached pages are forked before adding process-specific state.
type Loader struct{ images map[uint64]template }

func (cfg Config) read(name string) ([]byte, identity, error) {
	if cfg.Executable != nil {
		b, key, err := cfg.Executable(name)
		return b, identity{key, len(b)}, err
	}
	b, err := cfg.File(name)
	return b, identity{}, err
}

func Load(cfg Config) (Image, error) { return new(Loader).Load(cfg) }

func (l *Loader) prepare(cfg Config, data []byte, key identity) (template, error) {
	machine := elf.EM_AARCH64
	if cfg.AMD64 {
		machine = elf.EM_X86_64
	}
	t, ok := l.images[key.inode]
	hit := ok && t.machine == machine && t.exe == key && t.space.MaxPages == uint64(cfg.MemoryMiB)*256
	var ld []byte
	var loaderID identity
	if hit && t.main.interp != "" {
		var err error
		ld, loaderID, err = cfg.read(t.main.interp)
		if err != nil {
			return template{}, fmt.Errorf("interpreter %s: %w", t.main.interp, err)
		}
		hit = loaderID == t.ld
	}
	if hit {
		t.space = t.space.Fork()
		return t, nil
	}
	m := memory.New(cfg.MemoryMiB)
	main, err := mapELF(m, data, 0x40000000, key.inode != 0, machine)
	if err != nil {
		return template{}, err
	}
	t = template{machine: machine, exe: key, main: main, pc: main.entry, space: m}
	if main.interp != "" {
		if ld == nil {
			ld, loaderID, err = cfg.read(main.interp)
			if err != nil {
				return template{}, fmt.Errorf("interpreter %s: %w", main.interp, err)
			}
		}
		dynamic, err := mapELF(m, ld, interpreterBase, loaderID.inode != 0, machine)
		if err != nil {
			return template{}, err
		}
		t.pc, t.base, t.ld = dynamic.entry, dynamic.base, loaderID
		m.Next += mappingOffset
	}
	m.Heap, m.Brk = main.end, main.end
	if !m.Stack(stackTop-stackSize, stackSize) {
		return template{}, syscall.ENOMEM
	}
	if key.inode != 0 && (main.interp == "" || loaderID.inode != 0) {
		if l.images == nil {
			l.images = make(map[uint64]template)
		}
		m.FreezeImage()
		l.images[key.inode] = t
		t.space = m.Fork()
	}
	return t, nil
}

const stackTop, stackSize = uint64(0x7ffff00000), uint64(8 << 20)

func (l *Loader) Load(cfg Config) (Image, error) {
	var img Image
	exe, args := cfg.Path, cfg.Args
	if len(args) == 0 {
		args = []string{exe}
	}
	var data []byte
	var key identity
	for depth := 0; ; depth++ {
		if depth > 4 {
			return img, syscall.ELOOP
		}
		var err error
		data, key, err = cfg.read(exe)
		if err != nil {
			return img, err
		}
		if !bytes.HasPrefix(data, []byte("#!")) {
			break
		}
		line, _, _ := bytes.Cut(data[2:], []byte{10})
		line = bytes.TrimSpace(line)
		i := bytes.IndexAny(line, " \t")
		interp := string(line)
		var a []string
		if i >= 0 {
			interp = string(line[:i])
			a = []string{strings.TrimSpace(string(line[i:]))}
		}
		if interp == "" {
			return img, syscall.ENOEXEC
		}
		a = append(a, exe)
		exe = interp
		args = append(append([]string{exe}, a...), args[1:]...)
	}
	t, err := l.prepare(cfg, data, key)
	if err != nil {
		return img, err
	}
	m, main, pc, base := t.space, t.main, t.pc, t.base
	const bottom = stackTop - stackSize
	var random [16]byte
	rand.Read(random[:])
	rnd := stackTop - uint64(len(random))
	m.Write(rnd, random[:])
	sp := rnd
	str := func(s string) uint64 {
		n := uint64(len(s)) + 1
		if n > sp-bottom {
			sp = bottom
			return 0
		}
		sp -= n
		// The new stack is zero-filled, including each string terminator.
		m.Write(sp, []byte(s))
		return sp
	}
	arch, hwcap := "aarch64", uint64(3|1<<11) // FP, ASIMD, CPUID
	if cfg.AMD64 {
		arch, hwcap = "x86_64", 0x07888111
	}
	name, platform := str(cfg.Path), str(arch)
	uid, gid := uint64(cfg.UID), uint64(cfg.GID)
	aux := [...]uint64{3, main.phdr, 4, main.phent, 5, main.phnum, 6, memory.PageSize, 7, base, 8, 0, 9, main.entry, 11, uid, 12, uid, 13, gid, 14, gid, 15, platform, 16, hwcap, 17, 100, 23, 0, 25, rnd, 26, 0,
		27, 33, 28, 64, // Linux 7.3 AT_RSEQ_FEATURE_SIZE and AT_RSEQ_ALIGN
		31, name, 0, 0}
	n := 8 * (3 + len(args) + len(cfg.Env) + len(aux))
	if uint64(n) > sp-bottom {
		m.Release()
		return img, syscall.E2BIG
	}
	// Encode the contiguous pointer table and auxiliary vector in one write.
	var buf [512]byte
	words := buf[:0]
	if n > cap(words) {
		words = make([]byte, 0, n)
	}
	add := func(w uint64) { words = binary.LittleEndian.AppendUint64(words, w) }
	add(uint64(len(args)))
	for _, group := range [][]string{args, cfg.Env} {
		for _, v := range group {
			add(str(v))
		}
		add(0)
	}
	auxStart := len(words)
	for _, w := range aux {
		add(w)
	}
	sp = (sp - uint64(len(words))) &^ 15
	if sp < bottom {
		m.Release()
		return img, syscall.E2BIG
	}
	m.Write(sp, words)
	return Image{Space: m, PC: pc, SP: sp, Path: exe, Auxv: bytes.Clone(words[auxStart:])}, nil
}
