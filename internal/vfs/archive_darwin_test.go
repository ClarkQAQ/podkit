package vfs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/testguest"
)

func gzipMember(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Name = "root.tar"
	z.Extra = []byte{1, 2, 3, 4}
	z.Comment = "test"
	_, err := z.Write(data)
	check(t, err)
	check(t, z.Close())
	return buf.Bytes()
}

func TestDarwinAlpineGzip(t *testing.T) {
	src := testguest.Open(t)
	out := unpackGzip(src)
	if out == nil || src.Len() != 0 {
		t.Fatal("Alpine archive missed the single-member path")
	}
	reference, err := gzip.NewReader(testguest.Open(t))
	check(t, err)
	defer reference.Close()
	digest := <-out.digest
	for _, r := range []io.Reader{reference, out} {
		h := sha256.New()
		_, err := io.Copy(h, r)
		check(t, err)
		if !bytes.Equal(h.Sum(nil), digest[:]) {
			t.Fatal("Alpine archive differs from the streaming gzip output")
		}
	}
}

func TestDarwinGzipMember(t *testing.T) {
	want := bytes.Repeat([]byte("a long gzip payload\n"), 1<<16)
	member := gzipMember(t, want)
	src := strings.NewReader("prefix" + string(member))
	_, err := src.Seek(6, io.SeekStart)
	check(t, err)
	out := unpackGzip(src)
	if out == nil || src.Len() != 0 {
		t.Fatal("single gzip member not consumed")
	}
	got, err := io.ReadAll(out)
	check(t, err)
	if !bytes.Equal(got, want) {
		t.Fatal("native output differs")
	}
}

func TestDarwinGzipBlockBoundaries(t *testing.T) {
	data := make([]byte, 3*archiveBlockSize+1)
	for i := range data {
		data[i] = byte(i*7 + i/archiveBlockSize)
	}
	for _, n := range []int{1, archiveBlockSize - 1, archiveBlockSize, archiveBlockSize + 1, 3 * archiveBlockSize, len(data)} {
		member := gzipMember(t, data[:n])
		out := unpackGzip(bytes.NewReader(member))
		if out == nil || <-out.digest != sha256.Sum256(data[:n]) {
			t.Fatalf("wrong archive digest or length for %d bytes", n)
		}
		got, err := io.ReadAll(out)
		check(t, err)
		if !bytes.Equal(got, data[:n]) {
			t.Fatalf("wrong payload for %d bytes", n)
		}
		member[len(member)-8] ^= 1
		r := bytes.NewReader(member)
		if unpackGzip(r) != nil || r.Len() != len(member) {
			t.Fatalf("bad CRC consumed %d-byte payload", n)
		}
	}
}

type failSeekEnd struct{ *bytes.Reader }

func (r failSeekEnd) Seek(offset int64, whence int) (int64, error) {
	at, err := r.Reader.Seek(offset, whence)
	if whence == io.SeekEnd {
		return at, errors.New("seek failed after advancing")
	}
	return at, err
}

func TestDarwinGzipFallback(t *testing.T) {
	member := gzipMember(t, []byte("payload"))
	badCRC := bytes.Clone(member)
	badCRC[len(badCRC)-8] ^= 1
	short := bytes.Clone(member)
	binary.LittleEndian.PutUint32(short[len(short)-4:], 2)
	for name, data := range map[string][]byte{
		"plain":     bytes.Repeat([]byte{'a'}, 40),
		"empty":     gzipMember(t, nil),
		"truncated": member[:len(member)-3],
		"deflate":   append(bytes.Clone(member[:len(member)-9]), member[len(member)-8:]...),
		"crc":       badCRC,
		"size":      short,
		"padding":   append(append(bytes.Clone(member[:len(member)-8]), 0), member[len(member)-8:]...),
		"multiple":  append(bytes.Clone(member), member...),
		"seek":      member,
	} {
		t.Run(name, func(t *testing.T) {
			r := bytes.NewReader(append([]byte("prefix"), data...))
			_, err := r.Seek(6, io.SeekStart)
			check(t, err)
			var input io.Reader = r
			if name == "seek" {
				input = failSeekEnd{r}
			}
			if unpackGzip(input) != nil || r.Len() != len(data) {
				t.Fatal("failed fast path consumed input")
			}
		})
	}
}

func TestDarwinArchiveMatchesStreaming(t *testing.T) {
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	name := "\x1f\x8bfile" // A tar filename can start with the gzip signature.
	check(t, w.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: 5, Format: tar.FormatGNU}))
	_, err := io.WriteString(w, "hello")
	check(t, err)
	check(t, w.Close())
	data := raw.Bytes()
	if !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		t.Fatal("missing test signature")
	}
	member := gzipMember(t, data)
	split := append(gzipMember(t, data[:513]), gzipMember(t, data[513:])...)
	want, err := Load(bytes.NewBuffer(member))
	check(t, err)
	defer want.Close()
	for _, input := range []io.Reader{bytes.NewReader(member), bytes.NewReader(split), failSeekEnd{bytes.NewReader(member)}} {
		got, err := Load(input)
		check(t, err)
		checkFile(t, got, "/"+name, "hello")
		if got.disk.Base != want.disk.Base {
			t.Fatal("archive identity differs")
		}
		check(t, got.Close())
	}
	for _, damaged := range [][]byte{member[:len(member)-1], gzipMember(t, member)} {
		if _, err := Load(bytes.NewReader(damaged)); err == nil {
			t.Fatal("accepted truncated or nested gzip stream")
		}
	}
}

// Build an RFC 1951 stored stream with explicit boundaries.
func storedGzip(data []byte, lengths ...int) []byte {
	z := []byte{31, 139, 8, 0, 0, 0, 0, 0, 0, 3}
	at := 0
	for _, size := range lengths {
		z = append(z, 0)
		z = binary.LittleEndian.AppendUint16(z, uint16(size))
		z = binary.LittleEndian.AppendUint16(z, ^uint16(size))
		z = append(z, data[at:at+size]...)
		at += size
	}
	z = append(z, 1, 0, 0, 255, 255)
	z = binary.LittleEndian.AppendUint32(z, crc32.ChecksumIEEE(data))
	return binary.LittleEndian.AppendUint32(z, uint32(len(data)))
}

func TestDarwinParallelGzip(t *testing.T) {
	const first, last = 60000, 45000
	for _, size := range []int{32767, 32768, 65535} {
		data := make([]byte, first+size+2*last)
		for i := range data {
			data[i] = byte('a' + i%26)
		}
		member := storedGzip(data, first, size, last, last)
		want := first + 5
		if size < 32768 {
			want += size + 5
		}
		if got := storedBlockOffset(member[10 : len(member)-8]); got != want {
			t.Fatalf("size=%d split=%d want=%d", size, got, want)
		}
		out := unpackGzip(bytes.NewReader(member))
		if out == nil || <-out.digest != sha256.Sum256(data) {
			t.Fatalf("size=%d digest", size)
		}
		got, err := io.ReadAll(out)
		check(t, err)
		if !bytes.Equal(got, data) {
			t.Fatalf("size=%d reassembled stream differs", size)
		}
		for _, i := range []int{100, 10 + want + 5, len(member) - 100, len(member) - 8, len(member) - 4} {
			member[i] ^= 1
			r := bytes.NewReader(member)
			if unpackGzip(r) != nil || r.Len() != len(member) {
				t.Fatalf("accepted corruption at %d", i)
			}
			member[i] ^= 1
		}
	}
}

func TestDarwinFalseStoredBlock(t *testing.T) {
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	data := bytes.Repeat([]byte("x"), 180000)
	// A complete LEN/NLEN pair inside file data is not a block boundary.
	copy(data[50000:], []byte{0, 0, 128, 255, 127})
	check(t, w.WriteHeader(&tar.Header{Name: "file", Mode: 0644, Size: int64(len(data))}))
	_, err := w.Write(data)
	check(t, err)
	check(t, w.Close())
	member := storedGzip(raw.Bytes(), 60000, 60000, 60000, raw.Len()-180000)
	if got := storedBlockOffset(member[10 : len(member)-8]); got != 5+512+50000 {
		t.Fatalf("expected false candidate, got %d", got)
	}
	r := bytes.NewReader(member)
	if runtime.GOARCH == "arm64" && (unpackGzip(r) != nil || r.Len() != len(member)) {
		t.Fatal("false split consumed original reader")
	}
	f, err := Load(r)
	check(t, err)
	defer f.Close()
	got, err := f.ReadFile("/file")
	check(t, err)
	if !bytes.Equal(got, data) || f.disk.Base != sha256.Sum256(raw.Bytes()) {
		t.Fatal("fallback produced different contents")
	}
}

func TestDarwinBorrowedGzipInput(t *testing.T) {
	want := bytes.Repeat([]byte("borrowed gzip archive"), 1<<14)
	raw := append([]byte("prefix"), gzipMember(t, want)...)
	for _, corrupt := range []bool{false, true} {
		data := bytes.Clone(raw)
		if corrupt {
			data[len(data)-8] ^= 1
		}
		br := bytes.NewReader(data)
		_, err := br.Seek(6, io.SeekStart)
		check(t, err)
		archive := unpackGzip(br)
		if corrupt {
			if archive != nil || br.Len() != len(raw)-6 {
				t.Fatal("failed member consumed the input")
			}
			continue
		}
		if archive == nil || br.Len() != 0 || !bytes.Equal(data, raw) {
			t.Fatal("borrowed input modified or not consumed")
		}
		clear(data)
		got, err := io.ReadAll(archive)
		check(t, err)
		if !bytes.Equal(got, want) || <-archive.digest != sha256.Sum256(want) {
			t.Fatal("decoder retained input")
		}
	}
}

func TestDarwinDigestFallback(t *testing.T) {
	original := nativeDigest
	defer func() { nativeDigest = original }()
	nativeDigest = func(blocks <-chan []byte) ([sha256.Size]byte, bool) {
		for range blocks {
		}
		return [sha256.Size]byte{}, false
	}
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	check(t, w.WriteHeader(&tar.Header{Name: "file", Size: 1, Mode: 0600}))
	_, err := w.Write([]byte{42})
	check(t, err)
	check(t, w.Close())
	f, err := Load(bytes.NewReader(gzipMember(t, raw.Bytes())))
	check(t, err)
	defer f.Close()
	if f.disk.Base != sha256.Sum256(raw.Bytes()) {
		t.Fatal("fallback lost archive identity")
	}
}
