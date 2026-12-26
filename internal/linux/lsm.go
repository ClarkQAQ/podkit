package linux

// The guest implements capability checks and Landlock. Neither module
// publishes label contexts through the LSM getselfattr/setselfattr hooks.
func (t *task) lsmList(ids, size uint64, flags uint32) int64 {
	if flags != 0 {
		return -22
	}
	var b [4]byte
	if !t.Read(size, b[:]) || !t.Put32(size, 16) {
		return -14
	}
	if le.Uint32(b[:]) < 16 {
		return -7
	}
	if t.words(ids, 100, 110) != 0 {
		return -14
	}
	return 2
}

func (t *task) lsmGet(attr uint32, ctx, size uint64, flags uint32) int64 {
	if attr == 0 || size == 0 {
		return -22
	}
	var b [32]byte
	if !t.Read(size, b[:4]) {
		return -14
	}
	if flags != 0 {
		if flags != 1 || ctx == 0 {
			return -22
		}
		if !t.Read(ctx, b[:]) {
			return -14
		}
		if le.Uint64(b[:]) == 0 {
			return -22
		}
	}
	if !t.Put32(size, 0) {
		return -14
	}
	return -95
}

func (t *task) lsmSet(ctx uint64, size, flags uint32) int64 {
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
	n := le.Uint64(b[16:])
	if n > uint64(size) || n < 32 || le.Uint64(b[24:]) > n-32 {
		return -22
	}
	return -95
}
