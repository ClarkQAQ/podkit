package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

type layerRecord struct {
	name  string
	kind  byte
	value string
}

func fixtureLayer(t *testing.T, records ...layerRecord) v1.Layer {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, r := range records {
		h := tar.Header{
			Name: r.name, Typeflag: r.kind, Format: tar.FormatPAX,
			Mode: 04755, Uid: 1000, Gid: 1001, ModTime: time.Unix(1234, 5678),
		}
		switch r.kind {
		case tar.TypeReg:
			h.Size = int64(len(r.value))
		case tar.TypeLink, tar.TypeSymlink:
			h.Linkname = r.value
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := io.WriteString(w, r.value); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return static.NewLayer(b.Bytes(), types.OCIUncompressedLayer)
}

func mergedFS(t *testing.T, layers ...v1.Layer) *vfs.FS {
	t.Helper()
	dir := t.TempDir()
	var a, b bytes.Buffer
	for _, w := range []*bytes.Buffer{&a, &b} {
		if err := mergeLayers(t.Context(), layers, dir, w, nil); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("unstable root tar")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("spool cleanup %v: %v", entries, err)
	}
	fs, err := vfs.Load(&a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	return fs
}

func TestMergeLayersWhiteouts(t *testing.T) {
	base := fixtureLayer(t,
		layerRecord{"./etc/old", tar.TypeReg, "v1"},
		layerRecord{"etc/replaced", tar.TypeReg, "v1"},
		layerRecord{"etc/keep", tar.TypeReg, "kept"},
		layerRecord{"tree/other", tar.TypeReg, "old"},
		layerRecord{"opt/dir/stale", tar.TypeReg, "old"},
		layerRecord{"opt/dir2/stale", tar.TypeReg, "old"},
		layerRecord{"file", tar.TypeReg, "old"},
		layerRecord{"folder/child", tar.TypeReg, "old"},
	)
	next := fixtureLayer(t,
		layerRecord{"etc/", tar.TypeDir, ""},
		layerRecord{"etc/.wh.old", tar.TypeReg, ""},
		layerRecord{"etc/.wh.replaced", tar.TypeReg, ""},
		layerRecord{"etc/replaced", tar.TypeReg, "v2"},
		layerRecord{"tree/new", tar.TypeReg, "new"},
		layerRecord{".wh.tree", tar.TypeReg, ""},
		layerRecord{"opt/dir/new", tar.TypeReg, "new"},
		layerRecord{"opt/.wh..wh..opq", tar.TypeReg, ""},
		layerRecord{"file/", tar.TypeDir, ""},
		layerRecord{"file/child", tar.TypeReg, "child"},
		layerRecord{"folder", tar.TypeReg, "now a file"},
	)
	fs := mergedFS(t, base, next)
	for name, want := range map[string]string{
		"/etc/keep": "kept", "/etc/replaced": "v2", "/tree/new": "new",
		"/opt/dir/new": "new", "/file/child": "child", "/folder": "now a file",
	} {
		if got, err := fs.ReadFile(name); err != nil || string(got) != want {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"/etc/old", "/etc/.wh.old", "/tree/other", "/.wh.tree", "/opt/.wh..wh..opq", "/opt/dir/stale", "/opt/dir2"} {
		if _, err := fs.Lookup(name, false); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	n, err := fs.Lookup("/etc", false)
	if err != nil || n.Stat().Mode != vfs.Directory|04755 {
		t.Fatalf("directory metadata: %v, %v", n, err)
	}
	fs = mergedFS(t, base, fixtureLayer(t, layerRecord{"new", tar.TypeReg, "v2"}, layerRecord{".wh..wh..opq", tar.TypeReg, ""}))
	if _, err := fs.Lookup("/etc", false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opaque root: %v", err)
	}
	if b, err := fs.ReadFile("/new"); err != nil || string(b) != "v2" {
		t.Fatalf("opaque root: %q, %v", b, err)
	}
}

func TestMergeLayersLinks(t *testing.T) {
	long := strings.Repeat("long-", 36)
	payload := strings.Repeat("test", 40000)
	base := fixtureLayer(t,
		layerRecord{"bin", tar.TypeSymlink, "/usr/bin"},
		layerRecord{"usr/lib", tar.TypeSymlink, "../lib"},
		layerRecord{"old", tar.TypeLink, "bin/app"},
		layerRecord{"pair", tar.TypeLink, "old"},
		layerRecord{"usr/bin/app", tar.TypeReg, payload},
		layerRecord{"usr/bin/stale", tar.TypeReg, "old"},
		layerRecord{"lib/" + long, tar.TypeReg, "library"},
		layerRecord{"usr/source", tar.TypeReg, "source"},
		layerRecord{"survivor", tar.TypeLink, "usr/source"},
	)
	next := fixtureLayer(t,
		layerRecord{"bin/app", tar.TypeReg, "replacement"},
		layerRecord{"bin/.wh.stale", tar.TypeReg, ""},
		layerRecord{"usr/.wh.source", tar.TypeReg, ""},
		layerRecord{"usr/lib/new", tar.TypeReg, "via symlink"},
		layerRecord{"other", tar.TypeLink, "usr/lib/" + long},
		layerRecord{"symbolic", tar.TypeSymlink, "usr/lib/" + long},
	)
	fs := mergedFS(t, base, next)
	for name, want := range map[string]string{
		"/old": payload, "/pair": payload, "/usr/bin/app": "replacement", "/bin/app": "replacement",
		"/lib/new": "via symlink", "/other": "library", "/symbolic": "library", "/survivor": "source",
	} {
		if b, err := fs.ReadFile(name); err != nil || string(b) != want {
			t.Fatalf("%s: %d bytes, %v", name, len(b), err)
		}
	}
	if _, err := fs.Lookup("/usr/bin/stale", false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("whiteout under symlink: %v", err)
	}
	if target, err := fs.Readlink("/symbolic"); err != nil || target != "usr/lib/"+long {
		t.Fatalf("symlink: %q, %v", target, err)
	}
	n, err := fs.Lookup("/old", false)
	if err != nil {
		t.Fatal(err)
	}
	if s := n.Stat(); s.Nlink != 2 || s.UID != 1000 || s.GID != 1001 || s.Mode != vfs.Regular|04755 || s.Mtime != time.Unix(1234, 5678).UnixNano() {
		t.Fatalf("metadata: %+v", s)
	}
	if err := fs.WriteFile("/old", []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile("/pair"); err != nil || string(b) != "changed" {
		t.Fatalf("hard link: %q, %v", b, err)
	}
}

type trailerLayer struct {
	v1.Layer
	trailer io.Reader
}

func (l trailerLayer) Uncompressed() (io.ReadCloser, error) {
	r, err := l.Layer.Uncompressed()
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(r, l.trailer), r}, nil
}

type trailerReader func([]byte) (int, error)

func (r trailerReader) Read(p []byte) (int, error) { return r(p) }

func TestMergeLayersFailure(t *testing.T) {
	layer := fixtureLayer(t, layerRecord{"test", tar.TypeReg, "value"})
	digestErr := errors.New("bad digest")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, tc := range []struct {
		layer v1.Layer
		want  error
	}{
		{fixtureLayer(t, layerRecord{"a", tar.TypeLink, "b"}, layerRecord{"b", tar.TypeLink, "a"}), nil},
		{fixtureLayer(t, layerRecord{"a", tar.TypeSymlink, "a"}, layerRecord{"a/b", tar.TypeReg, "bad"}), nil},
		{static.NewLayer([]byte("broken"), types.OCIUncompressedLayer), io.ErrUnexpectedEOF},
		{trailerLayer{layer, trailerReader(func([]byte) (int, error) { return 0, digestErr })}, digestErr},
		{trailerLayer{layer, trailerReader(func([]byte) (int, error) { cancel(); return 0, io.EOF })}, context.Canceled},
	} {
		dir := t.TempDir()
		err := mergeLayers(ctx, []v1.Layer{tc.layer}, dir, io.Discard, nil)
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("got %v, expected failure %v", err, tc.want)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("spool cleanup %v: %v", entries, err)
		}
	}
}
