package linux

import (
	"strings"
	"syscall"
)

func (t *task) xattr(num uint64, args [6]uint64) int64 {
	const (
		set = iota
		get
		list
		remove
	)
	op := (num - 5) / 3
	fd, ptr, at := uint64(atCWD), args[0], uint64(0)
	name, value, size, flags := args[1], args[2], args[3], uint64(uint32(args[4]))
	if num >= 463 {
		op = num - 463
		fd, ptr, at = args[0], args[1], uint64(uint32(args[2]))
		name = args[3]
		if op == set || op == get {
			var data [16]byte
			if e := t.readStruct(args[4], args[5], 16, data[:]); e != 0 {
				return e
			}
			value, size, flags = le.Uint64(data[:]), uint64(le.Uint32(data[8:])), uint64(le.Uint32(data[12:]))
			if op == get && flags != 0 {
				return -22
			}
		} else {
			value, size = args[3], args[4]
		}
	} else {
		switch (num - 5) % 3 {
		case 1: // l*xattr
			at = atNoFollow
		case 2: // f*xattr
			fd, ptr, at = args[0], 0, atEmptyPath
		}
		if op == list {
			value, size = args[1], args[2]
		}
	}
	if at&^(atEmptyPath|atNoFollow) != 0 || op == set && flags&^3 != 0 {
		return -22
	}
	var key string
	if op != list {
		var ok bool
		key, ok = t.String(name)
		if !ok {
			return -14
		}
		if key == "" || len(key) > 255 {
			return -34
		}
	}
	var data []byte
	if op == set {
		if size > 65536 {
			return -7
		}
		data = make([]byte, size)
		if !t.Read(value, data) {
			return -14
		}
	} else {
		flags = 0
	}
	n, code := t.attributeNode(fd, ptr, at, false)
	if code != 0 {
		return code
	}
	if op != list && !strings.Contains(key, ".") {
		return -95
	}
	if op == get || op == list {
		data, ok, err := n.Xattr(key)
		if err != nil {
			return errno(err)
		}
		if !ok {
			return -61
		}
		if size != 0 {
			if size < uint64(len(data)) {
				return -34
			}
			if !t.Write(value, data) {
				return -14
			}
		}
		return int64(len(data))
	}
	err := n.SetXattr(key, data, uint32(flags), op == remove)
	if err == syscall.ENOENT {
		return -61
	}
	return t.pathResult(n.Path(), inAttrib, err)
}
