package linux

import "strings"

// The label ABI supports only the unconfined context. Arbitrary AppArmor
// profiles and policy loading are unavailable.
const (
	lsmAppArmor     = 104
	unconfinedLabel = "unconfined"
)

func (t *task) lsmList(ids, size uint64, flags uint32) int64 {
	if flags != 0 {
		return -22
	}
	modules := [...]uint64{100, 110, lsmAppArmor}
	const length = uint32(len(modules) * 8)
	var b [4]byte
	if !t.Read(size, b[:]) || !t.Put32(size, length) {
		return -14
	}
	if le.Uint32(b[:]) < length {
		return -7
	}
	if t.words(ids, modules[:]...) != 0 {
		return -14
	}
	return int64(len(modules))
}

func (t *task) lsmGet(attr uint32, ctx, size uint64, flags uint32) int64 {
	if attr == 0 || size == 0 {
		return -22
	}
	var raw [4]byte
	if !t.Read(size, raw[:]) {
		return -14
	}
	const length = uint32((32 + len(unconfinedLabel) + 7) &^ 7)
	var b [length]byte
	if flags != 0 {
		if flags != 1 || ctx == 0 {
			return -22
		}
		if !t.Read(ctx, b[:32]) {
			return -14
		}
		if le.Uint64(b[:]) == 0 {
			return -22
		}
		if le.Uint64(b[:]) != lsmAppArmor {
			attr = 0
		}
		clear(b[:32])
	}
	switch attr {
	case 100:
		if le.Uint32(raw[:]) < length {
			if !t.Put32(size, length) {
				return -14
			}
			return -7
		}
		if ctx != 0 {
			le.PutUint64(b[:], lsmAppArmor)
			le.PutUint64(b[16:], uint64(length))
			le.PutUint64(b[24:], uint64(len(unconfinedLabel)))
			copy(b[32:], unconfinedLabel)
			if !t.Write(ctx, b[:]) {
				return -14
			}
		}
		if !t.Put32(size, length) {
			return -14
		}
		return 1
	case 101, 104:
		return -2
	default:
		if !t.Put32(size, 0) {
			return -14
		}
		return -95
	}
}

func (t *task) lsmSet(attr uint32, ctx uint64, size, flags uint32) int64 {
	if flags != 0 || size < 32 {
		return -22
	}
	if size > 4096 {
		return -7
	}
	b := make([]byte, size)
	if !t.Read(ctx, b) {
		return -14
	}
	n, count := le.Uint64(b[16:]), le.Uint64(b[24:])
	if n > uint64(size) || n < 32 || count > n-32 {
		return -22
	}
	if le.Uint64(b) != lsmAppArmor || attr != 100 && attr != 101 {
		return -95
	}
	text, _, _ := strings.Cut(string(b[32:32+count]), "\x00")
	op, profile, _ := strings.Cut(strings.TrimSpace(text), " ")
	profile = strings.TrimSpace(profile)
	if profile == "" {
		return -22
	}
	if attr == 100 && (op == "permprofile" || op == "changeprofile") {
		if profile != unconfinedLabel {
			return -2
		}
		return 0
	}
	if op == "stack" || op == "exec" || op == "changehat" || op == "permhat" {
		return -95
	}
	return -22
}
