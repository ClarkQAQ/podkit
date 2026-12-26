package vfs

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"io"
	"runtime"
	"syscall"
	"unsafe"
)

//go:cgo_import_dynamic libcompression_init compression_stream_init "/usr/lib/libcompression.dylib"
//go:cgo_import_dynamic libcompression_process compression_stream_process "/usr/lib/libcompression.dylib"
//go:cgo_import_dynamic libcompression_destroy compression_stream_destroy "/usr/lib/libcompression.dylib"
//go:linkname archiveCall syscall.syscall
//go:uintptrescapes
func archiveCall(fn, a, b, c uintptr) (uintptr, uintptr, syscall.Errno)

const archiveBlockSize = 128 << 10

var initStream, processStream, destroyStream uintptr
var nativeDigest func(<-chan []byte) ([sha256.Size]byte, bool)

type compressionStream struct {
	dst     *byte
	dstSize uintptr
	src     *byte
	srcSize uintptr
	state   unsafe.Pointer
}

func init() { unpackArchive = unpackGzip }

// unpackGzip consumes one complete in-memory gzip member. A nil result
// leaves the original reader available to the streaming implementation.
func unpackGzip(r io.Reader) *unpackedTar {
	src, ok := r.(interface {
		io.ReaderAt
		io.Seeker
		Len() int
		Size() int64
	})
	if !ok {
		return nil
	}
	length, end := src.Len(), src.Size()
	start := end - int64(length)
	if length < 18 || length > 64<<20 || start < 0 {
		return nil
	}
	var magic [3]byte
	if _, err := src.ReadAt(magic[:], start); err != nil || magic != [3]byte{0x1f, 0x8b, 8} {
		return nil
	}
	var archive *unpackedTar
	if br, ok := src.(*bytes.Reader); ok {
		// WriteTo lends the unread slice for the duration of Write.
		// Use a copy so failed decoding never consumes the caller's input.
		cursor := *br
		d := gzipMemberDecoder{length: length}
		if _, err := cursor.WriteTo(&d); err != nil {
			return nil
		}
		archive = d.archive
	} else {
		data := make([]byte, length)
		if _, err := src.ReadAt(data, start); err != nil {
			return nil
		}
		archive = decodeMember(data)
	}
	if archive == nil {
		return nil
	}
	if pos, err := src.Seek(0, io.SeekEnd); err != nil || pos != end {
		_, _ = src.Seek(start, io.SeekStart)
		return nil
	}
	return archive
}

type gzipMemberDecoder struct {
	length  int
	archive *unpackedTar
}

func (d *gzipMemberDecoder) Write(data []byte) (int, error) {
	if len(data) == d.length {
		d.archive = decodeMember(data)
	}
	return len(data), nil
}

func decodeMember(data []byte) *unpackedTar {
	// The gzip trailer keeps the native decoder's final cursor in bounds.
	payloadEnd := len(data) - 8
	tail := data[payloadEnd:]
	n := int(binary.LittleEndian.Uint32(tail[4:]))
	if n == 0 || n > 64<<20 {
		return nil
	}
	body := bytes.NewReader(data[:payloadEnd])
	z, err := gzip.NewReader(body)
	if err != nil {
		return nil
	}
	z.Close()
	if body.Len() < 2 {
		return nil
	}
	payload := data[payloadEnd-body.Len() : payloadEnd]
	return decodeTar(payload, n, binary.LittleEndian.Uint32(tail[:]))
}

// A stored DEFLATE block covering the entire history window lets the
// suffix decode independently. Only consider candidates near the middle.
// Validate the candidate against the actual prefix output in inflate.
func storedBlockOffset(data []byte) int {
	const window = 32768
	if len(data) < window*4 {
		return 0
	}
	end := len(data) * 3 / 4
	for i := len(data) / 4; i < end; i++ {
		skip := bytes.IndexByte(data[i:end], 0)
		if skip < 0 {
			return 0
		}
		i += skip
		n := binary.LittleEndian.Uint16(data[i+1:])
		if n >= window && ^n == binary.LittleEndian.Uint16(data[i+3:]) && i+5+int(n) < len(data) {
			return i
		}
	}
	return 0
}

func decodeTar(payload []byte, n int, expected uint32) *unpackedTar {
	// Hash chunks in file order as they arrive. The parser may start
	// after CRC verification while the last chunk is still being hashed.
	// On amd64 let the parser overlap the slower digest. The queued slices
	// reference the decoder's output buffer, so no archive bytes are copied.
	depth := 2
	if runtime.GOARCH == "amd64" {
		depth = 32
	}
	blocks := make(chan []byte, depth)
	digest := make(chan [sha256.Size]byte, 1)
	native := nativeDigest
	go func() {
		if native != nil {
			if sum, ok := native(blocks); ok {
				digest <- sum
			} else {
				close(digest)
			}
			return
		}
		h := sha256.New()
		for b := range blocks {
			h.Write(b)
		}
		digest <- [sha256.Size]byte(h.Sum(nil))
	}()
	var crc uint32
	data := inflate(payload, n, func(b []byte) {
		blocks <- b
		crc = crc32.Update(crc, crc32.IEEETable, b)
	})
	close(blocks)
	if data == nil || crc != expected {
		return nil
	}
	return &unpackedTar{bytes.NewReader(data), data, digest}
}

func inflate(payload []byte, n int, consume func([]byte)) []byte {
	out := make([]byte, n+2)
	// On amd64 under binary translation the digest dominates startup.
	// Keep a single decoder and overlap it with hashing on that platform.
	split := 0
	if runtime.GOARCH == "arm64" {
		split = storedBlockOffset(payload)
	}
	if split == 0 {
		if decodeChunk(payload, out[:n+1], nil, consume) != n {
			return nil
		}
		return out[:n]
	}
	size := int(binary.LittleEndian.Uint16(payload[split+1:]))
	end := split + 5 + size
	tail := make([]byte, n+2)
	result := make(chan int)
	go func() { result <- decodeChunk(payload[split:], tail[:n+1], nil, nil) }()
	// Seal the prefix with a final empty stored block. Both decoders must
	// reach their exact boundaries and agree on the entire overlap.
	last := [6]byte{1, 0, 0, 255, 255}
	a := decodeChunk(payload[:end], out[:n+1], last[:5], consume)
	b := <-result
	if a < size || b < size || a+b-size != n {
		return nil
	}
	if !bytes.Equal(out[a-size:a], tail[:size]) || !bytes.Equal(tail[:size], payload[split+5:end]) {
		return nil
	}
	consume(tail[size:b])
	copy(out[a:n], tail[size:b])
	return out[:n]
}

// decodeChunk returns the length of one complete raw DEFLATE stream, or -1.
// Both buffers have an extra byte for the native stream cursors.
func decodeChunk(data, out, last []byte, consume func([]byte)) int {
	var stream compressionStream
	const decode, deflate, final = 1, 0x205, 1
	status, _, _ := archiveCall(initStream, uintptr(unsafe.Pointer(&stream)), decode, deflate)
	if status != 0 {
		return -1
	}
	// Feed the last byte separately. libcompression may buffer input
	// past the end of a stream, hiding extra bytes before the trailer.
	if last == nil {
		last = data[len(data)-1:]
		data = data[:len(data)-1]
	}
	stream.src, stream.srcSize = &data[0], uintptr(len(data))
	stream.dst = &out[0]
	var written int
	var flags uintptr
	for {
		if stream.srcSize == 0 && flags == 0 {
			stream.src, stream.srcSize = &last[0], uintptr(len(last))
			flags = final
		}
		stream.dstSize = uintptr(len(out) - written)
		if consume != nil {
			stream.dstSize = min(archiveBlockSize, stream.dstSize)
		}
		in, left := stream.srcSize, stream.dstSize
		status, _, _ = archiveCall(processStream, uintptr(unsafe.Pointer(&stream)), flags, 0)
		produced := int(left - stream.dstSize)
		if consume != nil && produced > 0 {
			consume(out[written : written+produced])
		}
		written += produced
		if status != 0 || written == len(out) || stream.srcSize == in && stream.dstSize == left {
			break
		}
	}
	valid := flags == final && status == 1 && stream.srcSize == 0 && written < len(out)
	archiveCall(destroyStream, uintptr(unsafe.Pointer(&stream)), 0, 0)
	runtime.KeepAlive(data)
	runtime.KeepAlive(last)
	runtime.KeepAlive(out)
	runtime.KeepAlive(&stream)
	if !valid {
		return -1
	}
	return written
}
