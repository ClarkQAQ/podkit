package vfs

import (
	"crypto/sha256"
	"unsafe"

	"golang.org/x/sys/unix"
)

//go:cgo_import_dynamic libSHAInit CC_SHA256_Init "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libSHAUpdate CC_SHA256_Update "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libSHAFinal CC_SHA256_Final "/usr/lib/libSystem.B.dylib"
var initSHA, updateSHA, finalSHA uintptr

func init() {
	if translated, _ := unix.SysctlUint32("sysctl.proc_translated"); translated == 1 {
		nativeDigest = translatedDigest
	}
}

// Keep the system digest running alongside decompression on Rosetta.
// Always drain the producer, even if the system call failed.
func translatedDigest(blocks <-chan []byte) ([sha256.Size]byte, bool) {
	var ctx struct { // CommonDigest.h CC_SHA256_CTX
		count [2]uint32
		hash  [8]uint32
		wbuf  [16]uint32
	}
	var sum [sha256.Size]byte
	ok, _, _ := archiveCall(initSHA, uintptr(unsafe.Pointer(&ctx)), 0, 0)
	for b := range blocks {
		if ok == 1 && len(b) != 0 {
			ok, _, _ = archiveCall(updateSHA, uintptr(unsafe.Pointer(&ctx)), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		}
	}
	if ok == 1 {
		ok, _, _ = archiveCall(finalSHA, uintptr(unsafe.Pointer(&sum)), uintptr(unsafe.Pointer(&ctx)), 0)
	}
	return sum, ok == 1
}
