package oci

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/storage"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestImageManagement(t *testing.T) {
	home := storage.Home(t.TempDir())
	dir := home.Path("oci")
	if images, err := ListImages(home); err != nil || len(images) != 0 {
		t.Fatalf("empty cache: %v, %v", images, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("listing created a cache")
	}
	r := newPullRegistry(t)
	d, _ := r.manifest(t, "linux", "arm64", "shared")
	idx := r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{d},
	})
	r.tag(idx)
	other := r.ref.Context().Tag("other")
	h, _ := r.objects.Load("latest")
	r.objects.Store("other", h)
	checkPull(t, dir, r.ref, PullMissing, d, "shared")
	checkPull(t, dir, other, PullMissing, d, "shared")
	requests := r.requests.Load()
	tags := []string{r.ref.Name(), other.Name()}
	images, err := ListImages(home)
	if err != nil || len(images) != 1 || !slices.Equal(images[0].References, tags) || images[0].Size == 0 || images[0].Created.IsZero() {
		t.Fatalf("catalog: %+v, %v", images, err)
	}
	index := r.ref.Context().Digest(idx.Digest.String())
	for _, id := range []string{r.ref.Name(), other.Name(), index.Name(), d.Digest.String(), d.Digest.Hex, d.Digest.Hex[:12]} {
		if info, err := InspectImage(home, id); err != nil || info.Digest != d.Digest.String() || !slices.Equal(info.References, tags) {
			t.Fatalf("inspect %s: %+v, %v", id, info, err)
		}
	}
	result, err := RemoveImage(home, r.ref.Name())
	if err != nil || result.Deleted != "" || !slices.Equal(result.Untagged, tags[:1]) {
		t.Fatalf("untag: %+v, %v", result, err)
	}
	if _, err := InspectImage(home, r.ref.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted tag: %v", err)
	}
	checkPull(t, dir, other, PullNever, d, "shared")
	checkPull(t, dir, index, PullNever, d, "shared")
	result, err = RemoveImage(home, other.Name())
	if err != nil || result.Deleted != d.Digest.String() || !slices.Equal(result.Untagged, tags[1:]) {
		t.Fatalf("last tag: %+v, %v", result, err)
	}
	for _, part := range []string{"images", "refs"} {
		if files, err := os.ReadDir(filepath.Join(dir, part)); err != nil || len(files) != 0 {
			t.Errorf("%s left behind: %v, %v", part, files, err)
		}
	}
	if r.requests.Load() != requests {
		t.Fatal("image management contacted the registry")
	}
}

func TestLegacyImageReferences(t *testing.T) {
	home := storage.Home(t.TempDir())
	dir := home.Path("oci")
	r := newPullRegistry(t)
	d, _ := r.manifest(t, "linux", "arm64", "old")
	r.tag(d)
	checkPull(t, dir, r.ref, PullMissing, d, "old")
	legacy := func() {
		t.Helper()
		for _, path := range []string{refPath(dir, r.ref), refPath(dir, r.ref.Context().Digest(d.Digest.String()))} {
			if err := os.WriteFile(path, []byte(d.Digest.String()+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(tags ...string) {
		t.Helper()
		images, err := ListImages(home)
		if err != nil || len(images) != 1 || images[0].Digest != d.Digest.String() || !slices.Equal(images[0].References, tags) {
			t.Fatalf("legacy images: %+v, %v", images, err)
		}
	}
	legacy()
	check()
	checkPull(t, dir, r.ref, PullNever, d, "old")
	check(r.ref.Name())
	legacy()
	if err := createContainer(home.Path("containers/app"), binding{Version: bindingVersion, Platform: "linux/arm64", Reference: r.ref.Name(), Digest: d.Digest.String()}); err != nil {
		t.Fatal(err)
	}
	check(r.ref.Name())
	for _, target := range []string{r.ref.Name(), d.Digest.Hex[:12]} {
		if _, err := RemoveImage(home, target); err == nil || !strings.Contains(err.Error(), "app") {
			t.Fatalf("removed bound image %s: %v", target, err)
		}
	}
	if err := RemoveContainer(home, "app"); err != nil {
		t.Fatal(err)
	}
	check(r.ref.Name())
	if result, err := RemoveImage(home, r.ref.Name()); err != nil || result.Deleted != d.Digest.String() {
		t.Fatalf("legacy removal: %+v, %v", result, err)
	}
}

func TestImageIDAndRetag(t *testing.T) {
	home := storage.Home(t.TempDir())
	dir := home.Path("oci")
	r := newPullRegistry(t)
	old, _ := r.manifest(t, "linux", "arm64", "old")
	r.tag(old)
	checkPull(t, dir, r.ref, PullMissing, old, "old")
	next, _ := r.manifest(t, "linux", "arm64", "new")
	r.tag(next)
	checkPull(t, dir, r.ref, PullAlways, next, "new")
	if info, err := InspectImage(home, old.Digest.Hex); err != nil || len(info.References) != 0 {
		t.Fatalf("old tag still visible: %+v, %v", info, err)
	}
	prefix := old.Digest.Hex[:12]
	other := prefix + strings.Repeat("f", 52)
	images := home.Path("oci/images")
	if err := os.CopyFS(filepath.Join(images, other), os.DirFS(filepath.Join(images, old.Digest.Hex))); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveImage(home, prefix); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous ID: %v", err)
	}
	if result, err := RemoveImage(home, old.Digest.String()); err != nil || result.Deleted != old.Digest.String() || len(result.Untagged) != 0 {
		t.Fatalf("previous digest: %+v, %v", result, err)
	}
	checkPull(t, dir, r.ref, PullNever, next, "new")
	if result, err := RemoveImage(home, prefix); err != nil || result.Deleted != "sha256:"+other {
		t.Fatalf("unique ID: %+v, %v", result, err)
	}
}

func TestImageRemovalDuringPull(t *testing.T) {
	home := storage.Home(t.TempDir())
	dir := home.Path("oci")
	r := newPullRegistry(t)
	old, _ := r.manifest(t, "linux", "arm64", "old")
	r.tag(old)
	checkPull(t, dir, r.ref, PullMissing, old, "old")
	next, _ := r.manifest(t, "linux", "arm64", "next")
	r.tag(next)
	opts := Options{Pull: PullAlways, Progress: func(p Progress) {
		if p.Stage == Merging {
			removal, err := RemoveImage(home, r.ref.Name())
			if err != nil || removal.Deleted != old.Digest.String() {
				t.Fatalf("removal during pull: %+v, %v", removal, err)
			}
		}
	}}
	if _, err := resolve(t.Context(), dir, r.ref, opts); err != nil {
		t.Fatal(err)
	}
	checkPull(t, dir, r.ref, PullNever, next, "next")
	if images, err := ListImages(home); err != nil || len(images) != 1 || images[0].Digest != next.Digest.String() {
		t.Fatalf("published images: %+v, %v", images, err)
	}
}
