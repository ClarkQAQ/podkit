package linux

func (t *task) hasCapability(capability int) bool {
	return t.EffectiveCaps&(uint64(1)<<uint(capability)) != 0
}

// Guest tasks start with empty sets unless explicitly launched with capabilities.
// capset can toggle effective bits within the remaining permitted set.
func (t *task) capabilities(num, header, data uint64) int64 {
	const version3 = 0x20080522
	var h [8]byte
	if !t.Read(header, h[:]) {
		return -14
	}
	size := 24
	switch le.Uint32(h[:]) {
	case 0x19980330:
		size = 12
	case 0x20071026, version3:
	default:
		if !t.Put32(header, version3) {
			return -14
		}
		if num == 91 || data != 0 {
			return -22
		}
	}
	pid := int(int32(le.Uint32(h[4:])))
	if num == 90 {
		if data == 0 {
			return 0
		}
		if pid < 0 {
			return -22
		}
		target := t
		if pid != 0 && pid != t.ID {
			target = t.tasks[pid]
			if target == nil {
				return -3
			}
		}
		var sets [24]byte
		le.PutUint32(sets[:], uint32(target.EffectiveCaps))
		le.PutUint32(sets[4:], uint32(target.PermittedCaps))
		le.PutUint32(sets[12:], uint32(target.EffectiveCaps>>32))
		le.PutUint32(sets[16:], uint32(target.PermittedCaps>>32))
		return t.copyout(data, sets[:size])
	}
	if pid != 0 && pid != t.ID {
		return -1
	}
	var caps [24]byte
	if !t.Read(data, caps[:size]) {
		return -14
	}
	effective := uint64(le.Uint32(caps[:])) | uint64(le.Uint32(caps[12:]))<<32
	permitted := uint64(le.Uint32(caps[4:])) | uint64(le.Uint32(caps[16:]))<<32
	if effective&^permitted != 0 || permitted&^t.PermittedCaps != 0 || le.Uint32(caps[8:])|le.Uint32(caps[20:]) != 0 {
		return -1
	}
	t.EffectiveCaps, t.PermittedCaps = effective, permitted
	return 0
}

func (t *task) scheduler(num, pid, arg, ptr uint64) int64 {
	pid = uint64(uint32(pid))
	if num <= 121 && int32(pid) < 0 {
		return -22
	}
	var priority [4]byte
	switch num {
	case 118, 119:
		if num == 118 {
			ptr = arg
		} else if int32(arg) < 0 {
			return -22
		}
		if ptr == 0 {
			return -22
		}
		if !t.Read(ptr, priority[:]) {
			return -14
		}
	case 121:
		if arg == 0 {
			return -22
		}
	}
	target := t
	if pid != 0 {
		target = t.tasks[int(pid)]
		if target == nil || target.Exited {
			return -3
		}
	}
	switch num {
	case 118, 119:
		arg = uint64(uint32(arg))
		if num == 118 {
			arg = uint64(target.Policy)
		}
		if arg != 0 && arg != 3 && arg != 5 || le.Uint32(priority[:]) != 0 {
			return -22
		}
		target.Policy = uint32(arg)
		t.updatePI()
		return 0
	case 120:
		return int64(target.Policy)
	case 121:
		if !t.Put32(arg, 0) {
			return -14
		}
		return 0
	}
	n := (uint64(t.CPUs) + 63) / 64 * 8
	if num == 123 && (arg < n || arg%8 != 0) {
		return -22
	}
	mask := make([]byte, n)
	if num == 122 {
		if !t.Read(ptr, mask[:min(n, arg)]) {
			return -14
		}
		any := false
		for i := 0; i < t.CPUs; i++ {
			any = any || mask[i/8]&(1<<(i%8)) != 0
		}
		if !any {
			return -22
		}
		for i := t.CPUs; i < len(mask)*8; i++ {
			mask[i/8] &^= 1 << (i % 8)
		}
		target.Affinity = mask
		return 0
	}
	if target.Affinity != nil {
		copy(mask, target.Affinity)
	} else {
		for i := range t.CPUs {
			mask[i/8] |= 1 << (i % 8)
		}
	}
	if !t.Write(ptr, mask) {
		return -14
	}
	return int64(n)
}

func (t *task) canRaiseNice(target *task, nice int32) bool {
	return nice >= target.Nice || uint64(20-nice) <= target.limit(13)[0] || t.hasCapability(capSysNice)
}

// Linux returns 20 - nice, choosing the largest such value over the selected threads.
func (t *task) priority(set bool, which, who uint32, nice int32) int64 {
	if which > 2 {
		return -22
	}
	if who == 0 {
		switch which {
		case 0:
			who = uint32(t.ID)
		case 1:
			who = uint32(t.pgid())
		case 2:
			who = t.ids(false).Real
		}
	}
	nice = min(19, max(-20, nice))
	result := int64(-3)
	changed := false
	for _, p := range t.tasks {
		if p.Exited || which == 0 && uint32(p.ID) != who || which == 1 && uint32(p.pgid()) != who || which == 2 && p.ids(false).Real != who {
			continue
		}
		if !set {
			result = max(result, 20-int64(p.Nice))
			continue
		}
		if t.UID != p.UID && t.UID != p.ids(false).Real && !t.hasCapability(capSysNice) {
			result = -1
			continue
		}
		if !t.canRaiseNice(p, nice) {
			result = -13
			continue
		}
		p.Nice = nice
		changed = true
		if result == -3 {
			result = 0
		}
	}
	if changed {
		t.updatePI()
	}
	return result
}
