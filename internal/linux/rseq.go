package linux

import "github.com/ClarkQAQ/podkit/internal/memory"

type rseqRegistration struct {
	Addr            uint64
	Size, Signature uint32
}

func (t *task) rseq(addr uint64, size, flags, signature uint32) int64 {
	if flags > 2 || addr&31 != 0 || size < 32 || size > 32 && addr&63 != 0 {
		return -22
	}
	if t.Rseq.Addr != 0 || flags == 1 {
		if t.Rseq.Addr == 0 || addr != t.Rseq.Addr || size != t.Rseq.Size {
			return -22
		}
		if signature != t.Rseq.Signature {
			return -1
		}
		if flags != 1 {
			return -16
		}
		if !t.Put64(addr, 0xffffffff00000000) || !t.Put64(addr+20, 0) {
			return -14
		}
		t.Rseq = rseqRegistration{}
		return 0
	}
	if !memory.Valid(addr, uint64(size)) || !t.writable(addr, 28) {
		return -14
	}
	t.Rseq = rseqRegistration{addr, size, signature}
	cpu := uint64(t.processor())
	// No slice extensions are granted.
	if t.words(addr, cpu|cpu<<32, 0, 0) != 0 || !t.Put32(addr+24, uint32(cpu)) {
		t.Rseq = rseqRegistration{}
		return -14
	}
	return 0
}

// A tick boundary is the only point where user code can be preempted.
// Fix up the saved PC before a signal frame or the next instruction sees it.
func (t *task) resumeRseq() bool {
	r := t.Rseq
	var data [32]byte
	if !t.Read(r.Addr, data[:28]) {
		return false
	}
	cpu := uint64(t.processor())
	if le.Uint64(data[:]) != cpu|cpu<<32 || le.Uint64(data[20:]) != cpu<<32 {
		if !t.Put64(r.Addr, cpu|cpu<<32) || !t.Put64(r.Addr+20, cpu<<32) {
			return false
		}
	}
	cs := le.Uint64(data[8:])
	if cs == 0 {
		return true
	}
	if !t.Read(cs, data[:]) || le.Uint64(data[:]) != 0 {
		return false
	}
	start, length, abort := le.Uint64(data[8:]), le.Uint64(data[16:]), le.Uint64(data[24:])
	if !memory.Valid(start, length) || abort-start < length || !t.Put64(r.Addr+8, 0) {
		return false
	}
	if t.PC-start < length {
		if abort < 4 || !t.Read(abort-4, data[:4]) || le.Uint32(data[:]) != r.Signature {
			return false
		}
		t.PC = abort
	}
	return true
}
