package vfs

import (
	"archive/tar"
	"bytes"
	"testing"
)

func TestOwnedArchivePages(t *testing.T) {
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	check(t, w.WriteHeader(&tar.Header{Name: "dir/", Typeflag: tar.TypeDir}))
	check(t, w.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "dir"}))
	const data = "original bytes"
	check(t, w.WriteHeader(&tar.Header{Name: "link/file", Mode: 0644, Size: int64(len(data))}))
	start := raw.Len()
	_, err := w.Write([]byte(data))
	check(t, err)
	check(t, w.WriteHeader(&tar.Header{Name: "alias", Typeflag: tar.TypeLink, Linkname: "dir/file"}))
	check(t, w.WriteHeader(&tar.Header{Name: "dir/other", Mode: 0644, Size: 3}))
	_, err = w.Write([]byte("end"))
	check(t, err)
	check(t, w.Close())

	source := raw.Bytes()
	archive := &unpackedTar{Reader: bytes.NewReader(source), data: source}
	f, err := loadTar(archive)
	check(t, err)
	defer f.Close()
	checkFile(t, f, "/dir/other", "end")
	n, err := f.Open("/alias", 2, 0)
	check(t, err)
	defer n.Close()
	readOnly := n.Immutable()
	if string(readOnly) != data || &readOnly[0] != &source[start] || cap(readOnly) != len(data) {
		t.Fatal("archive did not lend the exact file range")
	}
	_, err = n.WriteAt([]byte("X"), 0)
	check(t, err)
	page, err := n.SharedPage(0)
	check(t, err)
	page[1] = 'Y'
	checkFile(t, f, "/link/file", "XYiginal bytes")
	check(t, n.Truncate(2))
	check(t, n.Truncate(5))
	checkFile(t, f, "/dir/file", "XY\x00\x00\x00")
	if string(readOnly) != data {
		t.Fatal("overlay changed original image")
	}
	copyOfFS, err := Load(bytes.NewReader(source))
	check(t, err)
	defer copyOfFS.Close()
	source[start] = '!'
	checkFile(t, copyOfFS, "/alias", data)
}
