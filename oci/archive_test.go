package oci

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/storage"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

func TestReusableImage(t *testing.T) {
	ctx := t.Context()
	r := newPullRegistry(t)
	src := r.alpineImage(t, "A")
	r.tag(src)
	opts := Options{Home: storage.Home(t.TempDir())}
	img, err := Pull(ctx, r.ref.Name(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	requests := r.requests.Load()
	var archive bytes.Buffer
	n, err := img.WriteTo(&archive)
	if err != nil || n != int64(archive.Len()) {
		t.Fatalf("write = %d bytes of %d, %v", n, archive.Len(), err)
	}
	saved, err := Read(bytes.NewReader(archive.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	opts.Home, opts.Pull = storage.Home(t.TempDir()), PullNever
	imported, err := Load(ctx, bytes.NewBuffer(archive.Bytes()), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer imported.Close()
	offline, err := Pull(ctx, src.Digest.Hex[:12], opts)
	if err != nil {
		t.Fatal(err)
	}
	defer offline.Close()
	want, _, err := v1.SHA256(img.RootFS())
	if err != nil {
		t.Fatal(err)
	}
	for _, image := range []*Image{img, saved, saved, imported, offline} {
		if image.Digest() != src.Digest.String() || !slices.Equal(image.References(), []string{r.ref.Name()}) {
			t.Fatalf("image = %s %v", image.Digest(), image.References())
		}
		got, _, err := v1.SHA256(image.RootFS())
		if err != nil || got != want {
			t.Fatalf("root tar = %v, %v", got, err)
		}
		vm, err := podkit.Open(ctx, podkit.Config{Image: image})
		if err != nil {
			t.Fatal(err)
		}
		cmd := vm.Entrypoint()
		cmd.Env["VERSION"] = "changed"
		cmd.Args[0] = "changed"
		result, err := vm.Exec(ctx, vm.Entrypoint(), []byte("input"))
		if err = errors.Join(err, vm.Close()); err != nil {
			t.Fatal(err)
		}
		if result.ExitCode != 7 || string(result.Stdout) != "A A /tmp 12345:4567\ninput" || string(result.Stderr) != "diag\n" {
			t.Fatalf("entrypoint: %d %q %q", result.ExitCode, result.Stdout, result.Stderr)
		}
	}
	if r.requests.Load() != requests {
		t.Fatal("offline use contacted registry")
	}
	if _, err := podkit.Open(ctx, podkit.Config{Image: saved, RootFS: saved.RootFS()}); err == nil {
		t.Fatal("multiple guest sources accepted")
	}
	if result := saved.Entrypoint("pwd"); !slices.Equal(result.Args, []string{"-c", "pwd"}) {
		t.Fatalf("override: %+v", result)
	}
}

func TestSaveDockerArchive(t *testing.T) {
	ctx := t.Context()
	r := newPullRegistry(t)
	d, _ := r.manifest(t, "linux", "arm64", "docker test")
	r.tag(d)
	opts := Options{Home: storage.Home(t.TempDir())}
	var buf bytes.Buffer
	if err := Save(ctx, r.ref.Name(), &buf, opts); err != nil {
		t.Fatal(err)
	}
	v, err := tarball.Image(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	config, err := v.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	layers, err := v.Layers()
	if err != nil {
		t.Fatal(err)
	}
	if len(layers) != 1 || config.Architecture != "arm64" || !slices.Equal(config.Config.Cmd, []string{"cat", "/version"}) {
		t.Fatalf("docker config = %+v, %d layers", config, len(layers))
	}
	layer, err := layers[0].Uncompressed()
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close()
	h, _, err := v1.SHA256(layer)
	if err != nil || !slices.Equal(config.RootFS.DiffIDs, []v1.Hash{h}) {
		t.Fatalf("diffIDs = %v, layer = %v: %v", config.RootFS.DiffIDs, h, err)
	}
	fromStream, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer fromStream.Close()
	if !reflect.DeepEqual(fromStream.config, config.Config) {
		t.Fatalf("different config via Docker: %+v, saved: %+v", config.Config, fromStream.config)
	}
}

func TestBrokenArchive(t *testing.T) {
	r := newPullRegistry(t)
	d, _ := r.manifest(t, "linux", "arm64", "corruption marker")
	r.tag(d)
	opts := Options{Home: storage.Home(t.TempDir())}
	var buf bytes.Buffer
	if err := Save(t.Context(), r.ref.Name(), &buf, opts); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	pos := bytes.Index(data, []byte("corruption marker"))
	if pos < 0 {
		t.Fatal("missing layer")
	}
	data[pos] ^= 1
	target := Options{Home: storage.Home(t.TempDir())}
	for _, broken := range [][]byte{data, data[:pos], []byte("invalid")} {
		if _, err := Read(bytes.NewReader(broken)); err == nil {
			t.Fatal("read damaged image")
		}
		if _, err := Load(t.Context(), bytes.NewBuffer(broken), target); err == nil {
			t.Fatal("imported damaged image")
		}
	}
	if images, err := ListImages(target.Home); err != nil || len(images) != 0 {
		t.Fatalf("images = %v, %v", images, err)
	}
	if files, err := os.ReadDir(target.Home.Path("oci/tmp")); err != nil || len(files) != 0 {
		t.Fatalf("temporary files = %v, %v", files, err)
	}
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Save(cancelCtx, r.ref.Name(), io.Discard, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled save: %v", err)
	}
	if _, err := Load(cancelCtx, &buf, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled load: %v", err)
	}
}
