package main

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// These maps exist only until their descriptors close. No program is
// loaded, no object is pinned and nothing is attached to a kernel hook.
func (c checks) bpfMaps() {
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_MAP_CREATE, 0, 4097)
	c.record("bpf.oversize_attr", nil, syscallError(errno))
	c.bpfMap("bpf.hash.", unix.BPF_MAP_TYPE_HASH)
	c.bpfMap("bpf.array.", unix.BPF_MAP_TYPE_ARRAY)
}

func (c checks) bpfMap(prefix string, kind uint32) {
	create := [5]uint32{kind, 4, 8, 2, 0}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_MAP_CREATE, uintptr(unsafe.Pointer(&create)), unsafe.Sizeof(create))
	if !c.record(prefix+"create", nil, syscallError(errno)) {
		return
	}
	defer unix.Close(int(fd))
	flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
	c.record(prefix+"cloexec", flags&unix.FD_CLOEXEC != 0, err)
	var info [6]uint32
	query := struct {
		FD, Size uint32
		Data     *[6]uint32
	}{uint32(fd), uint32(unsafe.Sizeof(info)), &info}
	_, _, errno = unix.Syscall(unix.SYS_BPF, unix.BPF_OBJ_GET_INFO_BY_FD, uintptr(unsafe.Pointer(&query)), unsafe.Sizeof(query))
	if c.record(prefix+"info", nil, syscallError(errno)) {
		c.record(prefix+"metadata", query.Size == 24 && info[0] == kind && info[1] != 0 && info[2] == 4 && info[3] == 8 && info[4] == 2 && info[5] == 0, nil)
	}
	key := uint32(1)
	value := uint64(0)
	attr := struct {
		FD    uint32
		_     uint32
		Key   *uint32
		Value *uint64
		Flags uint64
	}{FD: uint32(fd), Key: &key, Value: &value}
	call := func(name string, cmd, size uintptr) bool {
		_, _, errno := unix.Syscall(unix.SYS_BPF, cmd, uintptr(unsafe.Pointer(&attr)), size)
		return c.record(prefix+name, nil, syscallError(errno))
	}
	if call("initial_lookup", unix.BPF_MAP_LOOKUP_ELEM, 32) {
		c.record(prefix+"initial_value", value, nil)
	}
	value = 0x1234
	if !call("update", unix.BPF_MAP_UPDATE_ELEM, 32) {
		return
	}
	attr.Flags = unix.BPF_NOEXIST
	call("noexist_collision", unix.BPF_MAP_UPDATE_ELEM, 32)
	attr.Flags = 0
	value = 0
	if call("lookup", unix.BPF_MAP_LOOKUP_ELEM, 32) {
		c.record(prefix+"value", value, nil)
	}
	attr.Key = nil
	value = 0
	if call("first_key", unix.BPF_MAP_GET_NEXT_KEY, 24) {
		c.record(prefix+"first_index", value, nil)
	}
	attr.Key = &key
	call("last_key", unix.BPF_MAP_GET_NEXT_KEY, 24)
	if call("delete", unix.BPF_MAP_DELETE_ELEM, 16) {
		call("after_delete", unix.BPF_MAP_LOOKUP_ELEM, 32)
		value = 1
		call("reinsert", unix.BPF_MAP_UPDATE_ELEM, 32)
	}
	if call("freeze", unix.BPF_MAP_FREEZE, 4) {
		value = 2
		call("write_frozen", unix.BPF_MAP_UPDATE_ELEM, 32)
	}
}
