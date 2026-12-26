package main

import (
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		c.asyncEvents()
		c.ringBoundaries()
		c.localKeys(filepath.Base(dir))
	})
}

func (c checks) ringBoundaries() {
	c.evidence("io_uring_setup", "ok", "io_uring.setup")
	c.evidence("io_uring_enter", "ok", "io_uring.enter_empty")
	c.evidence("io_uring_enter", "error", "io_uring.bad_enter")
	c.evidence("io_uring_enter", "edge", "io_uring.enter_flags")
	c.evidence("io_uring_register", "ok", "io_uring.register_sparse")
	c.evidence("io_uring_register", "error", "io_uring.unregister_again")
	c.evidence("io_uring_register", "edge", "io_uring.query_oversize")
	var params [30]uint32
	for _, tt := range []struct {
		key     string
		entries uintptr
		flags   uint32
	}{
		{"error.unknown_flags", 1, 1 << 31},
		{"edge.zero_entries", 0, 0},
		{"edge.one_entry", 1, 0},
	} {
		params[2] = tt.flags
		fd := c.acquire("io_uring_setup."+tt.key, unix.SYS_IO_URING_SETUP, tt.entries, uintptr(unsafe.Pointer(&params)))
		if fd >= 0 {
			unix.Close(fd)
		}
	}
}

func (c checks) asyncEvents() {
	var ctx uintptr
	c.invoke("io_setup.edge.zero_count", unix.SYS_IO_SETUP, 0, uintptr(unsafe.Pointer(&ctx)))
	c.invoke("io_setup.error.null_pointer", unix.SYS_IO_SETUP, 1, 0)
	c.invoke("io_setup.error.null_zero_count", unix.SYS_IO_SETUP, 0, 0)
	limit := func(key string, count uintptr) {
		var other uintptr
		if _, errno := c.invoke("io_setup.edge."+key, unix.SYS_IO_SETUP, count, uintptr(unsafe.Pointer(&other))); errno == 0 {
			unix.Syscall(unix.SYS_IO_DESTROY, other, 0, 0)
		}
	}
	limit("over_limit", 65537)
	limit("overflow", ^uintptr(0))
	if _, errno := c.invoke("io_setup.ok.create", unix.SYS_IO_SETUP, 64, uintptr(unsafe.Pointer(&ctx))); errno != 0 {
		return
	}
	defer func() {
		c.invoke("io_destroy.ok.created", unix.SYS_IO_DESTROY, ctx)
		c.invoke("io_destroy.edge.twice", unix.SYS_IO_DESTROY, ctx)
		c.invoke("io_destroy.error.no_context", unix.SYS_IO_DESTROY, 0)
	}()
	limit("cumulative_limit", 65536)
	var header [8]uint32
	n, err := unix.ProcessVMReadv(unix.Getpid(), []unix.Iovec{{Base: (*byte)(unsafe.Pointer(&header)), Len: 32}}, []unix.RemoteIovec{{Base: ctx, Len: 32}}, 0)
	c.record("aio.ring_header", []any{n, header[1] >= 2*64+2, header[2:]}, err)
	c.invoke("io_setup.error.initialized", unix.SYS_IO_SETUP, 4, uintptr(unsafe.Pointer(&ctx)))
	c.invoke("io_submit.edge.zero_count", unix.SYS_IO_SUBMIT, ctx, 0, 0)
	c.invoke("io_submit.error.null_array", unix.SYS_IO_SUBMIT, ctx, 1, 0)
	c.invoke("io_cancel.error.null_request", unix.SYS_IO_CANCEL, ctx, 0, 0)
	c.invoke("io_getevents.error.bad_minimum", unix.SYS_IO_GETEVENTS, ctx, 2, 1)
	c.invoke("io_getevents.edge.zero_count", unix.SYS_IO_GETEVENTS, ctx, 0, 0)
	c.invoke("io_pgetevents.error.bad_mask_pointer", unix.SYS_IO_PGETEVENTS, ctx, 0, 1, 0, 0, 1)
	c.invoke("io_pgetevents.edge.zero_count", unix.SYS_IO_PGETEVENTS, ctx, 0, 0)

	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if !c.record("aio.poll_eventfd", nil, err) {
		return
	}
	defer unix.Close(fd)
	// IOCB_CMD_POLL against an empty eventfd stays pending until cancellation.
	cb := &[8]uint64{123, 0, uint64(fd)<<32 | 5, unix.POLLIN}
	var pinned runtime.Pinner
	pinned.Pin(cb)
	defer pinned.Unpin()
	requests := [1]*[8]uint64{cb}
	cb[1] = 1
	c.invoke("io_cancel.error.invalid_key", unix.SYS_IO_CANCEL, ctx, uintptr(unsafe.Pointer(cb)), 0)
	cb[1] = 0
	c.invoke("io_submit.ok.pending_poll", unix.SYS_IO_SUBMIT, ctx, 1, uintptr(unsafe.Pointer(&requests)))
	cb[1] = 1
	c.invoke("io_cancel.error.modified_key", unix.SYS_IO_CANCEL, ctx, uintptr(unsafe.Pointer(cb)), 0)
	cb[1] = 0
	// Linux returns EINPROGRESS on accepted cancellation, then reports the result in the ring.
	c.invoke("io_cancel.ok.pending", unix.SYS_IO_CANCEL, ctx, uintptr(unsafe.Pointer(cb)), 0)
	c.invoke("io_cancel.edge.twice", unix.SYS_IO_CANCEL, ctx, uintptr(unsafe.Pointer(cb)), 0)

	read := func(key string, syscall uintptr) {
		var event [4]uint64
		ts := unix.Timespec{Sec: 1}
		n, _, errno := unix.Syscall6(syscall, ctx, 1, 1, uintptr(unsafe.Pointer(&event)), uintptr(unsafe.Pointer(&ts)), 0)
		c.record("sys."+key, []any{n, event[0], event[1] == uint64(uintptr(unsafe.Pointer(cb))), int64(event[2]), event[3]}, syscallError(errno))
	}
	read("io_getevents.ok.canceled_poll", unix.SYS_IO_GETEVENTS)
	cb[0], cb[3] = 456, unix.POLLOUT
	c.invoke("io_submit.ok.ready_poll", unix.SYS_IO_SUBMIT, ctx, 1, uintptr(unsafe.Pointer(&requests)))
	read("io_pgetevents.ok.ready_poll", unix.SYS_IO_PGETEVENTS)
}

func (c checks) localKeys(name string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const ring = unix.KEY_SPEC_PROCESS_KEYRING
	id, err := unix.AddKey("user", name, []byte("abc"), ring)
	if !c.record("sys.add_key.ok.temporary", nil, err) {
		return
	}
	defer unix.KeyctlInt(unix.KEYCTL_UNLINK, id, ring, 0, 0)
	_, err = unix.AddKey("user", name+"-empty", nil, ring)
	c.record("sys.add_key.error.empty_payload", nil, err)
	updated, err := unix.AddKey("user", name, []byte("1234"), ring)
	c.record("sys.add_key.edge.update", updated == id, err)
	var buf [4]byte
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf[:], 0)
	c.record("sys.keyctl.ok.own_payload", []any{n, buf}, err)
	buf = [4]byte{}
	n, err = unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf[:1], 0)
	c.record("sys.keyctl.edge.short", []any{n, buf}, err)
	serial, err := unix.KeyctlGetKeyringID(id, false)
	c.record("sys.keyctl.edge.user_serial", serial == id, err)
	_, err = unix.KeyctlInt(unix.KEYCTL_CLEAR, id, 0, 0, 0)
	c.record("sys.keyctl.error.clear_non_ring", nil, err)
	buf = [4]byte{}
	n, err = unix.KeyctlBuffer(unix.KEYCTL_DESCRIBE, id, buf[:], 0)
	c.record("sys.keyctl.edge.short_description", []any{n - len(name), buf}, err)

	caps := [8]byte{4: 1, 7: 1}
	size, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_CAPABILITIES, uintptr(unsafe.Pointer(&caps)), uintptr(len(caps)))
	c.record("sys.keyctl.edge.capability_padding", []any{size, caps[4:]}, syscallError(errno))

	typ, _ := unix.BytePtrFromString("user")
	request := func(key, desc string, dest int) {
		p, _ := unix.BytePtrFromString(desc)
		found, _, errno := unix.Syscall6(unix.SYS_REQUEST_KEY, uintptr(unsafe.Pointer(typ)), uintptr(unsafe.Pointer(p)), 0, uintptr(dest), 0, 0)
		c.record("sys.request_key."+key, found == uintptr(id), syscallError(errno))
	}
	request("ok.own_key", name, 0)
	request("error.absent", name+"-missing", 0)
	request("edge.same_keyring", name, ring)
}
