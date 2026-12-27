package oci

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/storage"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestPublishAndRetag(t *testing.T) {
	home := storage.Home(t.TempDir())
	fs := vfs.New()
	defer fs.Close()
	var tar bytes.Buffer
	if err := fs.WriteTar(&tar); err != nil {
		t.Fatal(err)
	}
	cfg := v1.Config{Cmd: []string{"first"}, Labels: map[string]string{"source": "original"}}
	refs := []string{"sample:first", "sample:stable"}
	first, err := Publish(t.Context(), home, "arm64", refs, cfg, bytes.NewReader(tar.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	copy := first.Config()
	copy.Labels["source"] = "changed"
	if first.Config().Labels["source"] != "original" {
		t.Fatal("Config shares state")
	}
	cfg.Cmd = []string{"second"}
	second, err := Publish(t.Context(), home, "arm64", refs[1:], cfg, bytes.NewReader(tar.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if first.Digest() == second.Digest() {
		t.Fatal("changing Cmd didn't change digest")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Publish(ctx, home, "arm64", refs, v1.Config{}, bytes.NewReader(tar.Bytes())); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	for i, want := range []*Image{first, second} {
		got, err := Pull(t.Context(), refs[i], Options{Home: home, Pull: PullNever})
		if err != nil {
			t.Fatal(err)
		}
		defer got.Close()
		if got.Digest() != want.Digest() {
			t.Fatalf("wrong binding for %s", refs[i])
		}
	}
	var archive bytes.Buffer
	if _, err := second.WriteTo(&archive); err != nil {
		t.Fatal(err)
	}
	saved, err := Read(&archive)
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	root, err := io.ReadAll(saved.RootFS())
	if err != nil || !bytes.Equal(root, tar.Bytes()) || saved.Entrypoint().Path != "second" || saved.Digest() != second.Digest() {
		t.Fatalf("archive changed: %v", err)
	}
	vm, cmd, err := Open(t.Context(), refs[1], Options{Home: home, Name: "pinned", PinnedDigest: first.Digest(), Pull: PullNever}, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	if cmd.Path != "first" {
		t.Fatalf("pin ignored: %+v", cmd)
	}
}

func TestTagImageKeepsPreviousTagsOnInvalidArchive(t *testing.T) {
	home := storage.Home(t.TempDir())
	fs := vfs.New()
	defer fs.Close()
	var tar bytes.Buffer
	if err := fs.WriteTar(&tar); err != nil {
		t.Fatal(err)
	}
	refs := []string{"local/test:stable", "local/test:latest"}
	publish := func(cmd string, tags []string) *Image {
		t.Helper()
		img, err := Publish(t.Context(), home, "arm64", tags, v1.Config{Cmd: []string{cmd}}, bytes.NewReader(tar.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := img.Close(); err != nil {
			t.Fatal(err)
		}
		return img
	}
	good := publish("first", refs)
	bad := publish("second", nil)
	path := bad.file.Name()
	for _, change := range []func(string) error{
		func(path string) error { return os.Truncate(path, int64(tar.Len()-1)) },
		os.Remove,
		func(path string) error { return os.Mkdir(path, 0755) },
	} {
		if err := change(path); err != nil {
			t.Fatal(err)
		}
		if img, err := TagImage(t.Context(), home, bad.Digest(), "arm64", refs); err == nil {
			img.Close()
			t.Fatal("retagged an invalid image")
		}
		for _, tag := range refs {
			img, err := Pull(t.Context(), tag, Options{Home: home, Pull: PullNever})
			if err != nil {
				t.Fatal(err)
			}
			img.Close()
			if img.Digest() != good.Digest() {
				t.Fatalf("changed tag %s on failure", tag)
			}
		}
	}
}
