package main

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"
)

// Only mark the probe's private directory and its own file.
func (c checks) fanotifyEvents(dir string) {
	c.fanotifyGroup(dir, "fanotify.fid.", unix.FAN_REPORT_FID)
	c.fanotifyGroup(dir, "fanotify.target.", unix.FAN_REPORT_DFID_NAME_TARGET)
}

func (c checks) fanotifyGroup(dir, key string, mode uint) {
	fd, err := unix.FanotifyInit(mode|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY)
	if !c.record(key+"init", nil, err) {
		return
	}
	defer unix.Close(fd)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	c.record(key+"flags", flags, err)
	mark := func(flags uint, mask uint64, name string) error {
		return unix.FanotifyMark(fd, flags, mask, unix.AT_FDCWD, name)
	}
	c.record(key+"permission_event", nil, mark(unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, dir))
	c.record(key+"rename_mark", nil, mark(unix.FAN_MARK_ADD, unix.FAN_RENAME, dir))
	const mask = unix.FAN_CREATE | unix.FAN_DELETE | unix.FAN_MOVE | unix.FAN_OPEN | unix.FAN_MODIFY | unix.FAN_CLOSE | unix.FAN_EVENT_ON_CHILD
	if !c.record(key+"mark", nil, mark(unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR, mask, dir)) {
		return
	}
	parent, _, err := unix.NameToHandleAt(unix.AT_FDCWD, dir, 0)
	if !c.record(key+"dir_handle", nil, err) {
		return
	}
	old, name := dir+"/fan-old", dir+"/fan-new"
	file, err := unix.Open(old, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if !c.record(key+"create", nil, err) {
		return
	}
	defer unix.Unlink(old)
	defer unix.Unlink(name)
	child, _, err := unix.NameToHandleAt(unix.AT_FDCWD, old, 0)
	if !c.record(key+"file_handle", nil, err) {
		unix.Close(file)
		return
	}
	var buf [2048]byte
	read := func(stage string) {
		n, err := unix.Read(fd, buf[:])
		if err != nil {
			c.record(key+stage, nil, err)
			return
		}
		c.record(key+stage, fanotifyRecords(buf[:n], parent, child), nil)
	}
	_, err = unix.Write(file, []byte{1})
	c.record(key+"write", nil, err)
	_, err = unix.Read(fd, buf[:unix.FAN_EVENT_METADATA_LEN])
	c.record(key+"short_read", nil, err)
	read("created")
	c.record(key+"file_mark", nil, mark(unix.FAN_MARK_ADD, unix.FAN_ATTRIB|unix.FAN_MOVE_SELF|unix.FAN_DELETE_SELF, old))
	c.record(key+"rename", nil, unix.Rename(old, name))
	read("renamed")
	c.record(key+"unlink", nil, unix.Unlink(name))
	read("unlinked")
	c.record(key+"close", nil, unix.Close(file))
	read("closed")
	c.record(key+"flush", nil, mark(unix.FAN_MARK_FLUSH, 0, ""))
	read("empty")
}

// Compare opaque file handles to name_to_handle_at on the same filesystem.
// Neither the handle bytes nor the process ID are stable across runs.
func fanotifyRecords(buf []byte, parent, child unix.FileHandle) []string {
	var records []string
	order := binary.LittleEndian
	for len(buf) != 0 {
		if len(buf) < unix.FAN_EVENT_METADATA_LEN {
			return []string{"short metadata"}
		}
		size := int(order.Uint32(buf))
		if size < unix.FAN_EVENT_METADATA_LEN || size > len(buf) || buf[4] != unix.FANOTIFY_METADATA_VERSION || order.Uint16(buf[6:]) != unix.FAN_EVENT_METADATA_LEN {
			return []string{"invalid metadata"}
		}
		record := fmt.Sprintf("%x nofd=%t self=%t", order.Uint64(buf[8:]), int32(order.Uint32(buf[16:])) == unix.FAN_NOFD, int(order.Uint32(buf[20:])) == unix.Getpid())
		for info := buf[unix.FAN_EVENT_METADATA_LEN:size]; len(info) != 0; {
			if len(info) < 20 {
				return []string{"short fid"}
			}
			length := int(order.Uint16(info[2:]))
			end := 20 + int(order.Uint32(info[12:]))
			if length%4 != 0 || end > length || length > len(info) {
				return []string{"invalid fid"}
			}
			id := "unknown"
			for i, h := range []unix.FileHandle{parent, child} {
				if int32(order.Uint32(info[16:])) == h.Type() && bytes.Equal(info[20:end], h.Bytes()) {
					id = [2]string{"dir", "file"}[i]
				}
			}
			record += fmt.Sprintf(" %d/%s/%s", info[0], id, unix.ByteSliceToString(info[end:length]))
			info = info[length:]
		}
		records = append(records, record)
		buf = buf[size:]
	}
	return records
}
