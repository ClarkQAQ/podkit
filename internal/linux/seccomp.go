package linux

import "slices"

const (
	scKillProcess = 0x80000000
	scKillThread  = 0
	scTrap        = 0x30000
	scErrno       = 0x50000
	scNotify      = 0x7fc00000
	scTrace       = 0x7ff00000
	scLog         = 0x7ffc0000
	scAllow       = 0x7fff0000
)

type seccompFilter struct {
	ID                uint64
	Program           []filterInsn
	Log, WaitKillable bool
}

type filterInsn struct {
	Op          uint16
	True, False uint8
	K           uint32
}

func (t *task) seccomp(op, flags, addr uint64) int64 {
	op, flags = uint64(uint32(op)), uint64(uint32(flags))
	if op != 1 && flags != 0 {
		return -22
	}
	switch op {
	case 0:
		if addr != 0 || t.SeccompMode == 2 {
			return -22
		}
		t.SeccompMode = 1
		return 0
	case 1:
		return t.installFilter(flags, addr)
	case 2:
		var b [4]byte
		if !t.Read(addr, b[:]) {
			return -14
		}
		switch le.Uint32(b[:]) {
		case scKillProcess, scKillThread, scTrap, scErrno, scNotify, scTrace, scLog, scAllow:
			return 0
		}
		return -95
	case 3:
		return t.copyout(addr, []byte{80, 0, 24, 0, 64, 0})
	}
	return -22
}

func (t *task) installFilter(flags, addr uint64) int64 {
	const (
		syncThreads  = 1
		listener     = 8
		syncESRCH    = 16
		waitKillable = 32
	)
	if flags&^63 != 0 || flags&(syncThreads|listener|syncESRCH) == syncThreads|listener || flags&(waitKillable|listener) == waitKillable {
		return -22
	}
	var desc [16]byte
	if !t.Read(addr, desc[:]) {
		return -14
	}
	n := int(le.Uint16(desc[:]))
	if n == 0 || n > 4096 {
		return -22
	}
	if !t.NoNewPrivs && !t.hasCapability(21) {
		return -13
	}
	raw := make([]byte, 8*n)
	if !t.Read(le.Uint64(desc[8:]), raw) {
		return -14
	}
	prog := decodeFilter(raw)
	if prog == nil || t.SeccompMode == 1 {
		return -22
	}
	total := n
	for _, f := range t.SeccompFilters {
		total += len(f.Program) + 4
	}
	if total > 32768 {
		return -12
	}
	if flags&syncThreads != 0 {
		for _, p := range t.tasks {
			if p.Group != t.Group || p == t || p.Exited {
				continue
			}
			m := len(p.SeccompFilters)
			if p.SeccompMode == 1 || m > len(t.SeccompFilters) || m != 0 && p.SeccompFilters[m-1].ID != t.SeccompFilters[m-1].ID {
				if flags&syncESRCH != 0 {
					return -3
				}
				return int64(p.ID)
			}
		}
	}
	var fd int64
	t.filterID++
	if flags&listener != 0 {
		for _, old := range t.SeccompFilters {
			if t.listeners[old.ID] != nil {
				return -16
			}
		}
		file := &file{listener: t.filterID, name: "anon_inode:seccomp notify", flags: 2}
		fd = t.addfd(file, 0, true)
		if fd < 0 {
			return fd
		}
		t.registerListener(file)
	}
	f := seccompFilter{ID: t.filterID, Program: prog, Log: flags&2 != 0, WaitKillable: flags&waitKillable != 0}
	t.SeccompFilters = append(slices.Clip(t.SeccompFilters), f)
	t.SeccompMode = 2
	if flags&syncThreads != 0 {
		for _, p := range t.tasks {
			if p.Group == t.Group && !p.Exited {
				p.SeccompMode, p.SeccompFilters = 2, t.SeccompFilters
				p.NoNewPrivs = p.NoNewPrivs || t.NoNewPrivs
			}
		}
	}
	return fd
}

// All classic BPF jumps go forward. Intersect the initialized scratch slots
// at each join, rejecting a load if any incoming path skipped its store.
func decodeFilter(raw []byte) []filterInsn {
	n := len(raw) / 8
	if n == 0 || len(raw) != n*8 {
		return nil
	}
	prog := make([]filterInsn, n)
	init := make([]uint16, n+1)
	for i := 1; i < n; i++ {
		init[i] = 0xffff
	}
	for pc := range prog {
		b := raw[pc*8:]
		i := filterInsn{le.Uint16(b), b[2], b[3], le.Uint32(b[4:])}
		prog[pc] = i
		mask := init[pc]
		switch i.Op {
		case 0x06, 0x16:
			continue
		case 0x20:
			if i.K >= 64 || i.K&3 != 0 {
				return nil
			}
		case 0x60, 0x61:
			if i.K >= 16 || mask&(1<<i.K) == 0 {
				return nil
			}
		case 0x02, 0x03:
			if i.K >= 16 {
				return nil
			}
			mask |= 1 << i.K
		case 0x05:
			if i.K >= uint32(n-pc-1) {
				return nil
			}
			init[pc+1+int(i.K)] &= mask
			continue
		case 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d, 0x45, 0x4d:
			yes, no := pc+1+int(i.True), pc+1+int(i.False)
			if yes >= n || no >= n {
				return nil
			}
			init[yes] &= mask
			init[no] &= mask
			continue
		case 0x34:
			if i.K == 0 {
				return nil
			}
		case 0x64, 0x74:
			if i.K >= 32 {
				return nil
			}
		case 0, 1, 0x80, 0x81, 0x07, 0x87, 0x84,
			0x04, 0x0c, 0x14, 0x1c, 0x24, 0x2c, 0x3c, 0x44, 0x4c, 0x54, 0x5c, 0x6c, 0x7c, 0xa4, 0xac:
		default:
			return nil
		}
		init[pc+1] &= mask
	}
	if op := prog[n-1].Op; op != 6 && op != 0x16 {
		return nil
	}
	return prog
}

func runFilter(prog []filterInsn, data *[16]uint32) uint32 {
	var a, x uint32
	var mem [16]uint32
	for pc := 0; pc < len(prog); pc++ {
		i := prog[pc]
		k := i.K
		switch i.Op {
		case 0:
			a = k
		case 1:
			x = k
		case 2:
			mem[k] = a
		case 3:
			mem[k] = x
		case 0x20:
			a = data[k/4]
		case 0x60:
			a = mem[k]
		case 0x61:
			x = mem[k]
		case 0x80:
			a = 64
		case 0x81:
			x = 64
		case 0x07:
			x = a
		case 0x87:
			a = x
		case 0x05:
			pc += int(k)
		case 0x06:
			return k
		case 0x16:
			return a
		default:
			if i.Op&8 != 0 {
				k = x
			}
			if i.Op&7 == 5 {
				c := i.Op >> 4
				if c == 1 && a == k || c == 2 && a > k || c == 3 && a >= k || c == 4 && a&k != 0 {
					pc += int(i.True)
				} else {
					pc += int(i.False)
				}
				continue
			}
			switch i.Op >> 4 {
			case 0:
				a += k
			case 1:
				a -= k
			case 2:
				a *= k
			case 3:
				if k == 0 {
					return 0
				}
				a /= k
			case 4:
				a |= k
			case 5:
				a &= k
			case 6:
				a <<= k & 31
			case 7:
				a >>= k & 31
			case 8:
				a = -a
			case 10:
				a ^= k
			}
		}
	}
	return 0
}

// Inspect the original ABI registers before translating x86 syscall numbers.
func (t *task) filterCall(num, ip uint64, args [6]uint64) (int64, bool) {
	if t.SeccompMode == 1 {
		if t.X86 != nil && (num == 0 || num == 1 || num == 60 || num == 15) ||
			t.X86 == nil && (num == 63 || num == 64 || num == 93 || num == 139) {
			return 0, false
		}
		t.fatalSignal(9)
		return 0, true
	}
	data := [16]uint32{uint32(num), 0xc00000b7, uint32(ip), uint32(ip >> 32)}
	if t.X86 != nil {
		data[1] = 0xc000003e
	}
	for i, v := range args {
		data[4+2*i] = uint32(v)
		data[5+2*i] = uint32(v >> 32)
	}
	// A sibling may install another filter via TSYNC while this call
	// waits for a response. Only new calls enter the new filter chain.
	if n := t.SeccompWait; n != nil {
		if n.Data == data {
			return t.resumeNotification(n)
		}
		t.clearSeccompWait()
	}
	action := uint32(scAllow)
	var chosen *seccompFilter
	for i := len(t.SeccompFilters) - 1; i >= 0; i-- {
		f := &t.SeccompFilters[i]
		v := runFilter(f.Program, &data)
		if int32(v&0xffff0000) < int32(action&0xffff0000) {
			action, chosen = v, f
		}
	}
	kind, val := action&0xffff0000, action&0xffff
	if kind == scLog || chosen != nil && chosen.Log {
		t.logMessage(5, "seccomp pid=%d arch=%x syscall=%d action=%#x", t.ID, data[1], num, action)
	}
	switch kind {
	case scAllow, scLog:
		return 0, false
	case scErrno:
		return -int64(min(val, 4095)), true
	case scNotify:
		return t.notifySyscall(chosen, data)
	case scTrace:
		tr := t.Ptrace
		if tr == nil || tr.Options&ptraceSeccomp == 0 {
			return -38, true
		}
		if tr.Recheck {
			return 0, false
		}
		tr.Pending, tr.Recheck, tr.SeccompData = true, true, val
		t.traceStop(5|7<<8, 3)
		return t.block(), true
	case scTrap:
		if t.ignored(31) || t.Mask&(1<<30) != 0 {
			t.fatalSignal(31)
		} else {
			t.queueSignal(31, signalInfo{Code: 1, Errno: int32(val), CallAddr: ip, Value: uint64(data[1])<<32 | uint64(data[0])})
		}
		return resume, true
	case scKillThread:
		t.exit(159, 31, nil)
	default:
		t.fatalSignal(31)
	}
	return 0, true
}
