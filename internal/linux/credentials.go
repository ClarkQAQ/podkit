package linux

// The common case needs no extra state. Divergent IDs are replaced rather
// than mutated, so a cloned task can keep its previous credentials.
type savedIDs struct {
	Real, Saved uint32
}

type taskIDs struct {
	Real, Effective, Saved, FS uint32
}

func (t *task) ids(group bool) taskIDs {
	id, other, fs := t.UID, t.UserIDs, t.FSUID
	if group {
		id, other, fs = t.GID, t.GroupIDs, t.FSGID
	}
	ids := taskIDs{id, id, id, id}
	if other != nil {
		ids.Real, ids.Saved = other.Real, other.Saved
	}
	if fs != nil {
		ids.FS = *fs
	}
	return ids
}

func (i taskIDs) contains(id uint32) bool {
	return id == i.Real || id == i.Effective || id == i.Saved
}

func (t *task) setIDs(num uint64, a, b, c uint32) int64 {
	const omit = ^uint32(0)
	group := num == 143 || num == 144 || num == 149 || num == 152
	capability, fs, other := capSetUID, &t.FSUID, &t.UserIDs
	if group {
		capability, fs, other = capSetGID, &t.FSGID, &t.GroupIDs
	}
	allowed := t.hasCapability(capability)
	old := t.ids(group)
	next := old
	switch num {
	case 151, 152: // setfsuid and setfsgid return the previous ID even on failure.
		if a != omit && a != old.FS && (allowed || old.contains(a)) {
			*fs = &a
		}
		return int64(old.FS)
	case 144, 146:
		if a == omit {
			return -22
		}
		if allowed {
			next.Real, next.Saved = a, a
		} else if a != old.Real && a != old.Saved {
			return -1
		}
		next.Effective = a
	case 143, 145:
		if a != omit {
			if !allowed && a != old.Real && a != old.Effective {
				return -1
			}
			next.Real = a
		}
		if b != omit {
			if !allowed && !old.contains(b) {
				return -1
			}
			next.Effective = b
		}
		if a != omit || b != omit && b != old.Real {
			next.Saved = next.Effective
		}
	case 147, 149:
		for i, p := range []*uint32{&next.Real, &next.Effective, &next.Saved} {
			value := [3]uint32{a, b, c}[i]
			if value == omit {
				continue
			}
			if !allowed && !old.contains(value) {
				return -1
			}
			*p = value
		}
		if next == old && (b == omit || b == old.FS) {
			return 0
		}
	}

	*fs, *other = nil, nil
	if next.Real != next.Effective || next.Saved != next.Effective {
		*other = &savedIDs{next.Real, next.Saved}
	}
	if group {
		if t.Groups == nil && t.GID != next.Effective {
			t.Groups = []uint32{t.GID}
		}
		t.GID = next.Effective
		return 0
	}
	if old.contains(0) && !next.contains(0) {
		t.EffectiveCaps = 0
		if !t.KeepCaps {
			t.PermittedCaps = 0
		}
	} else if old.Effective == 0 && next.Effective != 0 {
		t.EffectiveCaps = 0
	} else if old.Effective != 0 && next.Effective == 0 {
		t.EffectiveCaps = t.PermittedCaps
	}
	t.UID = next.Effective
	return 0
}
