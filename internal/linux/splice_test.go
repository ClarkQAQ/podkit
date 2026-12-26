package linux

import (
	"testing"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

func TestSendfileImageOffsets(t *testing.T) {
	image, err := vfs.Load(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	const name = "/etc/alpine-release"
	src, err := image.Open(name, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	p := socketTask(t, nil)
	dst := p.open("/tmp/result", 0x42, 0600)
	if dst < 0 {
		t.Fatal(dst)
	}
	in := &file{name: name, node: src, flags: 2}
	out := p.fds[int(dst)]
	data := src.Immutable()
	if len(data) < 3 {
		t.Fatal("missing original image data")
	}
	p.Put64(0x1000, 2)
	if n := p.splice(71, in, out, 0x1000, 0, 1<<20, 0); n != int64(len(data)-2) || in.offset != 0 || p.Uint64(0x1000) != uint64(len(data)) {
		t.Fatal("wrong explicit offset", n, in.offset, p.Uint64(0x1000))
	}
	if n := p.splice(71, in, out, 0x1000, 0, 1<<20, 0); n != 0 {
		t.Fatal("expected EOF", n)
	}
	if _, err = src.WriteAt([]byte("!!"), 0); err != nil {
		t.Fatal(err)
	}
	if n := p.splice(71, in, out, 0, 0, 2, 0); n != 2 || in.offset != 2 {
		t.Fatal("wrong implicit offset", n, in.offset)
	}
	got, err := p.fs().ReadFile("/tmp/result")
	if err != nil || string(got) != string(data[2:])+"!!" {
		t.Fatalf("sendfile read stale image bytes: %q %v", got, err)
	}
}
