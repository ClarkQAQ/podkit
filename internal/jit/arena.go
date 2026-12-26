package jit

import "unsafe"

// Arena publishes guest translations. Shared translations remain immutable.
// Discard all entry points before resetting an arena.
type Arena struct{ cache Cache }

// Next returns the address Publish will use. No code has been allocated
// before the first publication, so there are no direct links to resolve.
func (a *Arena) Next() uintptr {
	c := &a.cache
	off := (c.used + 15) &^ 15
	if c.failed || off >= len(c.arena) {
		return 0
	}
	return uintptr(unsafe.Pointer(&c.arena[off]))
}

func (a *Arena) Publish(code []byte) uintptr {
	c := &a.cache
	if len(code) == 0 || c.failed {
		return 0
	}
	if c.arena == nil {
		if err := c.allocate(arenaSize); err != nil {
			c.failed = true
			return 0
		}
	}
	off := (c.used + 15) &^ 15
	if off+len(code) > len(c.arena) {
		return 0
	}
	e := Engine{Cache: c}
	if !e.patch(off, code) {
		return 0
	}
	c.used = off + len(code)
	return uintptr(unsafe.Pointer(&c.arena[off]))
}

func (a *Arena) Close()     { a.cache.Close() }
func (a *Arena) Full() bool { return a.cache.used > arenaSize-65536 || a.cache.failed }

// Shareable requires separate write and execute mappings. With a single
// mapping, publishing code could revoke execution on a neighboring block.
func (a *Arena) Shareable() bool {
	c := &a.cache
	if c.arena == nil && !c.failed && !c.dual(arenaSize) {
		c.failed = true
	}
	return c.writer != nil
}

// Rewrite updates an idle private block through its writable alias.
// Keep the original exit on hosts that only support appending translations.
func (a *Arena) Rewrite(entry uintptr, bytes []byte) {
	c := &a.cache
	if c.writer == nil || appendOnly {
		return
	}
	off := entry - uintptr(unsafe.Pointer(&c.arena[0]))
	if off > uintptr(c.used) || len(bytes) > c.used-int(off) {
		return
	}
	e := Engine{Cache: c}
	e.patch(int(off), bytes)
}
