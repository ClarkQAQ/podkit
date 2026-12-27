package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

type pullRegistry struct {
	ref              name.Reference
	requests, layers atomic.Int64
	objects          sync.Map
}

func newPullRegistry(t *testing.T) *pullRegistry {
	t.Helper()
	r := new(pullRegistry)
	s := httptest.NewServer(r)
	t.Cleanup(s.Close)
	ref, err := name.ParseReference(s.Listener.Addr().String() + "/app:latest")
	if err != nil {
		t.Fatal(err)
	}
	r.ref = ref
	return r
}

func (r *pullRegistry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.requests.Add(1)
	switch req.URL.Path {
	case "/v2/":
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="http://%s/token",service="test"`, req.Host))
		w.WriteHeader(http.StatusUnauthorized)
		return
	case "/token":
		if req.URL.Query().Get("scope") != "repository:app:pull" {
			http.Error(w, "bad scope", http.StatusForbidden)
			return
		}
		io.WriteString(w, `{"token":"anonymous"}`)
		return
	}
	if req.Header.Get("Authorization") != "Bearer anonymous" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h, ok := r.objects.Load(path.Base(req.URL.Path))
	if !ok {
		http.NotFound(w, req)
		return
	}
	h.(http.HandlerFunc)(w, req)
}

func (r *pullRegistry) add(t *testing.T, typ types.MediaType, value any) v1.Descriptor {
	t.Helper()
	data, ok := value.([]byte)
	if !ok {
		var err error
		data, err = json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
	}
	h, size, err := v1.SHA256(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r.objects.Store(h.String(), http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if typ.IsLayer() {
			r.layers.Add(1)
		}
		w.Header().Set("Content-Type", string(typ))
		w.Write(data)
	}))
	return v1.Descriptor{MediaType: typ, Digest: h, Size: size}
}

func (r *pullRegistry) tag(d v1.Descriptor) {
	h, _ := r.objects.Load(d.Digest.String())
	r.objects.Store("latest", h)
}

func (r *pullRegistry) version(t *testing.T, text string) v1.Descriptor {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "version", Mode: 0644, Size: int64(len(text))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, text); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return r.add(t, types.OCIUncompressedLayer, buf.Bytes())
}

func (r *pullRegistry) manifest(t *testing.T, system, arch, text string) (v1.Descriptor, v1.Descriptor) {
	t.Helper()
	layer := r.version(t, text)
	cfg := r.add(t, types.OCIConfigJSON, v1.ConfigFile{
		OS: system, Architecture: arch, Config: v1.Config{Cmd: []string{"cat", "/version"}},
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{layer.Digest}},
	})
	d := r.add(t, types.OCIManifestSchema1, v1.Manifest{
		SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: cfg, Layers: []v1.Descriptor{layer},
	})
	d.Platform = &v1.Platform{OS: system, Architecture: arch}
	return d, layer
}

func checkPull(t *testing.T, dir string, ref name.Reference, pull PullPolicy, want v1.Descriptor, text string) {
	t.Helper()
	img, err := resolve(t.Context(), dir, ref, Options{Pull: pull, Platform: want.Platform.OS + "/" + want.Platform.Architecture})
	if err != nil {
		t.Error(err)
		return
	}
	if img.digest != want.Digest.String() || strings.Join(img.config.Cmd, " ") != "cat /version" || img.rootfs != filepath.Join(dir, "images", want.Digest.Hex, "rootfs.tar") {
		t.Errorf("unexpected image: %+v", img)
		return
	}
	f, err := os.Open(img.rootfs)
	if err != nil {
		t.Error(err)
		return
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			t.Errorf("version file missing: %v", err)
			return
		}
		if h.Name == "version" {
			b, err := io.ReadAll(tr)
			if err != nil || string(b) != text {
				t.Errorf("version = %q, %v; want %q", b, err, text)
			}
			return
		}
	}
}

func TestResolveRegistry(t *testing.T) {
	r, dir := newPullRegistry(t), t.TempDir()
	amd, _ := r.manifest(t, "linux", "amd64", "x86")
	arm, _ := r.manifest(t, "linux", "arm64", "old")
	idx := r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{amd, arm},
	})
	r.tag(idx)
	if _, err := resolve(t.Context(), dir, r.ref, Options{Pull: PullNever}); !errors.Is(err, os.ErrNotExist) || r.requests.Load() != 0 {
		t.Fatalf("offline miss: %v, %d requests", err, r.requests.Load())
	}
	checkPull(t, dir, r.ref, PullMissing, arm, "old")
	n := r.requests.Load()
	for _, ref := range []name.Reference{r.ref, r.ref.Context().Digest(idx.Digest.String()), r.ref.Context().Digest(arm.Digest.String())} {
		checkPull(t, dir, ref, PullMissing, arm, "old")
		checkPull(t, dir, ref, PullNever, arm, "old")
	}
	if r.requests.Load() != n {
		t.Error("a cache hit contacted the registry")
	}
	checkPull(t, dir, r.ref, PullAlways, arm, "old")
	if r.requests.Load() == n || r.layers.Load() != 1 {
		t.Error("expected manifest refresh without a layer download")
	}
	next, _ := r.manifest(t, "linux", "arm64", "new")
	r.tag(next)
	checkPull(t, dir, r.ref, PullMissing, arm, "old")
	checkPull(t, dir, r.ref, PullAlways, next, "new")
	checkPull(t, dir, r.ref, PullNever, next, "new")
	checkPull(t, dir, r.ref.Context().Digest(arm.Digest.String()), PullNever, arm, "old")
}

func TestResolveFailedRefresh(t *testing.T) {
	r, dir := newPullRegistry(t), t.TempDir()
	old, previous := r.manifest(t, "linux", "arm64", "old")
	r.tag(old)
	checkPull(t, dir, r.ref, PullMissing, old, "old")
	amd, _ := r.manifest(t, "linux", "amd64", "x86")
	r.tag(r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{amd},
	}))
	if _, err := resolve(t.Context(), dir, r.ref, Options{Pull: PullAlways, Platform: "linux/arm64"}); err == nil || !strings.Contains(err.Error(), "linux/amd64") || !strings.Contains(err.Error(), "linux/arm64") {
		t.Fatalf("wrong platform index: %v", err)
	}
	for _, platform := range [][2]string{{"linux", "amd64"}, {"windows", "arm64"}} {
		bad, _ := r.manifest(t, platform[0], platform[1], "bad")
		r.tag(bad)
		if _, err := resolve(t.Context(), dir, r.ref, Options{Pull: PullAlways, Platform: "linux/arm64"}); err == nil || !strings.Contains(err.Error(), "linux/arm64") {
			t.Fatalf("wrong platform: %v", err)
		}
	}
	if r.layers.Load() != 1 {
		t.Error("downloaded layers of an incompatible image")
	}
	next, layer := r.manifest(t, "linux", "arm64", "new")
	r.tag(next)
	// This is a valid tar of the expected size, but the digest is wrong.
	other, _ := r.objects.Load(previous.Digest.String())
	r.objects.Store(layer.Digest.String(), other)
	opts := Options{Pull: PullAlways, Progress: func(p Progress) {
		if p.Stage == LayerComplete || p.Stage == PullComplete {
			t.Errorf("reported an invalid download as complete: %+v", p)
		}
	}}
	if _, err := resolve(t.Context(), dir, r.ref, opts); err == nil {
		t.Fatal("layer digest mismatch accepted")
	}
	r.objects.Delete(layer.Digest.String())
	if _, err := resolve(t.Context(), dir, r.ref, Options{Pull: PullAlways}); err == nil {
		t.Fatal("missing layer accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.objects.Store(layer.Digest.String(), http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		cancel()
		<-req.Context().Done()
	}))
	if _, err := resolve(ctx, dir, r.ref, Options{Pull: PullAlways}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled pull: %v", err)
	}
	checkPull(t, dir, r.ref, PullNever, old, "old")
	if _, err := cachedImage(dir, next.Digest.String()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("incomplete image published: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "tmp")); err != nil || len(entries) != 0 {
		t.Errorf("temporary files after failure: %v, %v", entries, err)
	}
}

func TestResolveConcurrent(t *testing.T) {
	r, dir := newPullRegistry(t), t.TempDir()
	d, _ := r.manifest(t, "linux", "arm64", "complete")
	r.tag(d)
	alias := r.ref.Context().Tag("alias")
	h, _ := r.objects.Load("latest")
	r.objects.Store("alias", h)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { checkPull(t, dir, r.ref, PullMissing, d, "complete") })
		wg.Go(func() { checkPull(t, dir, alias, PullAlways, d, "complete") })
	}
	wg.Wait()
	if n := r.layers.Load(); n != 1 {
		t.Fatalf("downloaded the same layer %d times", n)
	}
	checkPull(t, dir, r.ref, PullNever, d, "complete")
	checkPull(t, dir, alias, PullNever, d, "complete")
	for name, count := range map[string]int{"refs": 2, "images": 1, "tmp": 0} {
		entries, err := os.ReadDir(filepath.Join(dir, name))
		if err != nil || len(entries) != count {
			t.Errorf("%s: %v, %v", name, entries, err)
		}
	}
}

func TestPullLeaseCancellation(t *testing.T) {
	if dir := os.Getenv("PODKIT_TEST_PULL_CACHE"); dir != "" {
		digest, err := v1.NewHash(os.Getenv("PODKIT_TEST_PULL_DIGEST"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		defer cancel()
		_, err = imageLease(ctx, dir, digest)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected cancellation while another process holds the lease, got %v", err)
		}
		return
	}
	r, dir := newPullRegistry(t), t.TempDir()
	old, _ := r.manifest(t, "linux", "arm64", "old")
	next, _ := r.manifest(t, "linux", "arm64", "next")
	r.tag(old)
	failed := errors.New("download interrupted")
	_, err := cacheImage(t.Context(), dir, next.Digest, []name.Reference{r.ref}, "linux/arm64", false, nil, func() (archiveSource, error) {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPullLeaseCancellation$")
		cmd.Env = append(os.Environ(), "PODKIT_TEST_PULL_CACHE="+dir, "PODKIT_TEST_PULL_DIGEST="+next.Digest.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("waiting pull: %s, %v", out, err)
		}
		// The lease must not block publication of a different image.
		checkPull(t, dir, r.ref, PullMissing, old, "old")
		return archiveSource{}, failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("failed pull: %v", err)
	}
	checkPull(t, dir, r.ref, PullNever, old, "old")
	r.tag(next)
	checkPull(t, dir, r.ref, PullAlways, next, "next")
}

func TestResolveIncompleteCache(t *testing.T) {
	r, dir := newPullRegistry(t), t.TempDir()
	d, _ := r.manifest(t, "linux", "arm64", "complete")
	r.tag(d)
	checkPull(t, dir, r.ref, PullMissing, d, "complete")
	for _, file := range []string{"rootfs.tar", "config.json"} {
		if err := os.Remove(filepath.Join(dir, "images", d.Digest.Hex, file)); err != nil {
			t.Fatal(err)
		}
		n := r.requests.Load()
		if _, err := resolve(t.Context(), dir, r.ref, Options{Pull: PullNever}); !errors.Is(err, os.ErrNotExist) || r.requests.Load() != n {
			t.Errorf("offline miss without %s: %v", file, err)
		}
		checkPull(t, dir, r.ref, PullMissing, d, "complete")
		checkPull(t, dir, r.ref, PullNever, d, "complete")
	}
}

func TestDockerHubRefPath(t *testing.T) {
	a := name.MustParseReference("alpine")
	b := name.MustParseReference("docker.io/library/alpine:latest")
	if refPath("cache", a) != refPath("cache", b) {
		t.Fatal("Docker Hub aliases use separate caches")
	}
}
