// Linux arm64 guest. Drive the ALSA UAPI directly, without libasound.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func main() {
	exchange("/dev/snd/pcmC0D0p", false)
	exchange("/dev/snd/pcmC0D0c", true)
}

func exchange(name string, capture bool) {
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	ioctl := func(req uintptr, arg unsafe.Pointer) {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), req, uintptr(arg)); e != 0 {
			panic(fmt.Sprintf("ioctl %#x: %s", req, e))
		}
	}
	var version uint32
	ioctl(0x80044100, unsafe.Pointer(&version))
	if version>>16 != 2 {
		panic("unexpected ALSA protocol")
	}

	// Request 44.1 kHz, stereo, interleaved S16_LE samples.
	le := binary.LittleEndian
	var hw [608]byte
	for i, v := range []uint32{1 << 3, 1 << 2, 1} {
		le.PutUint32(hw[4+i*32:], v)
	}
	for i := range 12 {
		le.PutUint32(hw[264+i*12:], ^uint32(0))
	}
	set := func(index int, v uint32) {
		le.PutUint32(hw[260+index*12:], v)
		le.PutUint32(hw[264+index*12:], v)
	}
	set(2, 2)
	set(3, 44100)
	set(5, 256)
	set(9, 1024)
	le.PutUint32(hw[512:], ^uint32(0))
	ioctl(0xc2604110, unsafe.Pointer(&hw))
	if le.Uint32(hw[260:]) != 16 || le.Uint32(hw[272:]) != 32 {
		panic("unexpected PCM width")
	}
	ioctl(0xc2604111, unsafe.Pointer(&hw))
	ioctl(0x4140, nil)

	samples := [8]int16{-32768, 32767, -2, 3, 0, 1, 12345, -23456}
	xfer := struct {
		Result int64
		Data   *int16
		Frames uint64
	}{Data: &samples[0], Frames: 4}
	if capture {
		clear(samples[:])
		ioctl(0x80184151, unsafe.Pointer(&xfer))
		if samples != [8]int16{1, -1, 42, 255, -32768, 32767, 123, 456} {
			panic("invalid capture samples")
		}
	} else {
		ioctl(0x40184150, unsafe.Pointer(&xfer))
	}
	runtime.KeepAlive(samples)
	if xfer.Result != int64(xfer.Frames) {
		panic("short PCM transfer")
	}
	if capture {
		ioctl(0x4143, nil)
	} else {
		ioctl(0x4144, nil)
	}
}
