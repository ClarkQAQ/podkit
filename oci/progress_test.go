package oci

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/storage"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestPullProgress(t *testing.T) {
	r := newPullRegistry(t)
	d := r.alpineImage(t, "A")
	r.tag(d)
	h, size, err := v1.SHA256(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	layers := []v1.Descriptor{{Digest: h, Size: size}, r.version(t, "A")}
	var stages []PullStage
	var layer int
	var downloaded int64
	opts := Options{Home: storage.Home(t.TempDir()), Name: "app"}
	opts.Progress = func(p Progress) {
		if p.Reference != r.ref.String() {
			t.Errorf("wrong reference %q", p.Reference)
		}
		if p.Stage == Downloading || p.Stage == LayerComplete {
			if p.Layer != layer+1 || p.Layers != len(layers) || p.Digest != layers[layer].Digest.String() || p.Total != layers[layer].Size {
				t.Errorf("wrong layer metadata: %+v", p)
			}
			if p.Downloaded < downloaded || p.Downloaded > p.Total {
				t.Errorf("invalid progress after %d bytes: %+v", downloaded, p)
			}
			downloaded = p.Downloaded
			if p.Stage == LayerComplete {
				if p.Downloaded != p.Total {
					t.Errorf("incomplete download: %+v", p)
				}
				layer++
				downloaded = 0
			}
		}
		if p.Stage == PullComplete && p.Digest != d.Digest.String() {
			t.Errorf("wrong image digest: %s", p.Digest)
		}
		stages = append(stages, p.Stage)
	}
	for range 2 {
		vm, _, err := Open(t.Context(), r.ref.String(), opts, podkit.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if err := vm.Close(); err != nil {
			t.Fatal(err)
		}
	}
	want := []PullStage{Pulling, Downloading, LayerComplete, Downloading, LayerComplete, Merging, PullComplete}
	if got := slices.Compact(stages); !slices.Equal(got, want) {
		t.Fatalf("pull and cache hit: %v, want %v", got, want)
	}
}

func TestPullSameImageFromProgress(t *testing.T) {
	r := newPullRegistry(t)
	d, _ := r.manifest(t, "linux", "arm64", "nested")
	r.tag(d)
	home := storage.Home(t.TempDir())
	var nested string
	opts := Options{Home: home, Pull: PullAlways, Progress: func(p Progress) {
		if p.Stage != Merging {
			return
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		img, err := Pull(ctx, r.ref.Name(), Options{Home: home, Pull: PullMissing})
		if err != nil {
			t.Errorf("nested pull: %v", err)
			return
		}
		defer img.Close()
		nested = img.Digest()
	}}
	img, err := Pull(t.Context(), r.ref.Name(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if nested != d.Digest.String() || img.Digest() != nested {
		t.Fatalf("outer digest %q, nested digest %q, want %q", img.Digest(), nested, d.Digest)
	}
}

func TestCancelPullProgress(t *testing.T) {
	r := newPullRegistry(t)
	d, _ := r.manifest(t, "linux", "arm64", "cancel")
	r.tag(d)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := Options{Home: storage.Home(t.TempDir()), Progress: func(p Progress) {
		if p.Stage == Downloading && p.Downloaded > 0 {
			cancel()
		}
		if p.Stage == LayerComplete || p.Stage == Merging || p.Stage == PullComplete {
			t.Errorf("event after cancellation: %+v", p)
		}
	}}
	if _, _, err := Open(ctx, r.ref.String(), opts, podkit.Config{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled download: %v", err)
	}
}
