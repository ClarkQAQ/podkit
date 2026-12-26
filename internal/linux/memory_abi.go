package linux

import "github.com/ClarkQAQ/podkit/internal/memory"

func (t *task) syncMemory(addr, n uint64, flags uint32) int64 {
	if flags&^7 != 0 || addr&memory.Mask != 0 || flags&5 == 5 {
		return -22
	}
	n = memory.Up(n)
	if n == 0 {
		return 0
	}
	if addr+n < addr {
		return -12
	}
	if flags&2 != 0 {
		for a := range t.Locked {
			if a >= addr && a < addr+n {
				return -16
			}
		}
	}
	mapped := memory.Valid(addr, n) && t.mappedSpan(addr, addr+n)
	if flags&4 != 0 {
		for a, p := range t.Pages {
			if a >= addr && a < addr+n && p.Shared && p.Dirty {
				if err := t.fs().Sync(); err != nil {
					return errno(err)
				}
				break
			}
		}
	}
	if !mapped {
		return -12
	}
	return 0
}

// The scheduler joins running vCPUs before dispatching a system call.
// Registrations belong to the mm shared by CLONE_VM tasks.
func (t *task) memoryBarrier(cmd, flags uint32, cpu int32) int64 {
	if flags != 0 && !(cmd == 128 && flags == 1) {
		return -22
	}
	switch cmd {
	case 0:
		return 1023
	case 1, 2:
		return 0
	case 4, 16, 64, 256:
		t.Barriers |= cmd
	case 8, 32, 128:
		if t.Barriers&(cmd<<1) == 0 {
			return -1
		}
		if cmd == 32 {
			t.CodeVersion++
		}
		if cmd == 128 {
			for _, p := range t.tasks {
				if p != t && p.Space == t.Space && p.Rseq.Addr != 0 && (flags == 0 || int32(p.processor()) == cpu) && !p.resumeRseq() {
					p.fatalSignal(11)
				}
			}
		}
	case 512:
		return int64(t.Barriers)
	default:
		return -22
	}
	return 0
}

func (t *task) keyAllocated(key int32) bool {
	return key >= 0 && key < 16 && int8(key) != t.ExecuteKey && t.Keys&(1<<key) != 0
}

const initialPKRU = 0x55555554 // x86 disables data access to nondefault keys on exec.

func (t *task) allocateKey(flags, rights uint64) int64 {
	if flags != 0 || rights > 15 || t.isX86() && rights > 3 {
		return -22
	}
	// The arm64 guest CPU does not advertise FEAT_S1POE.
	if !t.isX86() {
		return -28
	}
	for key := range 16 {
		if t.Keys&(1<<key) != 0 {
			continue
		}
		t.Keys |= 1 << key
		t.X86.PKRU = t.X86.PKRU&^(3<<(2*key)) | uint32(rights)<<(2*key)
		t.UseKeyRights(t.X86.PKRU)
		return int64(key)
	}
	return -28
}

// The first plain PROT_EXEC mapping reserves a private key for the mm.
// It is unavailable to pkey_free and explicit pkey_mprotect calls.
func (t *task) executeOnlyKey() int32 {
	if t.ExecuteKey < 0 {
		key := t.allocateKey(0, 1)
		if key < 0 {
			return -1
		}
		t.ExecuteKey = int8(key)
	} else if bit := uint32(1) << (2 * t.ExecuteKey); t.X86.PKRU&bit == 0 {
		t.X86.PKRU = t.X86.PKRU&^(2*bit) | bit
	}
	return int32(t.ExecuteKey)
}
