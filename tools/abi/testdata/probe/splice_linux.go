package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func (c checks) splice() {
	data, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if !c.record("splice.mmap", nil, err) {
		return
	}
	defer unix.Munmap(data)
	var a, b [2]int
	for i, pipe := range []*[2]int{&a, &b} {
		if !c.record([]string{"splice.pipe_in", "splice.pipe_out"}[i], nil, unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC)) {
			return
		}
		defer unix.Close(pipe[0])
		defer unix.Close(pipe[1])
	}
	// A native vmsplice may retain the source page. Keep it immutable and
	// mapped until both pipes are closed.
	n := copy(data, "probe")
	vec := []unix.Iovec{{Base: &data[0], Len: uint64(n)}}
	w, err := unix.Vmsplice(a[1], vec, unix.SPLICE_F_NONBLOCK)
	if !c.record("splice.vmsplice", w, err) {
		return
	}
	copied, err := unix.Tee(a[0], b[1], n, unix.SPLICE_F_NONBLOCK)
	if !c.record("splice.tee", copied, err) {
		return
	}
	var buf [16]byte
	read, err := unix.Read(b[0], buf[:])
	c.record("splice.tee_data", string(buf[:max(read, 0)]), err)
	moved, err := unix.Splice(a[0], nil, b[1], nil, n, unix.SPLICE_F_NONBLOCK)
	if !c.record("splice.move", moved, err) {
		return
	}
	read, err = unix.Read(b[0], buf[:])
	c.record("splice.moved_data", string(buf[:max(read, 0)]), err)
	read, err = unix.Read(a[0], buf[:])
	c.record("splice.input_drained", read, err)
}
