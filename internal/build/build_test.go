package build

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

func put(t testing.TB, dir, name, contents string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
}

func buildImage(t *testing.T, opts Options, cached int) (*oci.Image, *vfs.FS) {
	t.Helper()
	var out bytes.Buffer
	opts.Output = &out
	img, err := Build(t.Context(), opts)
	if err != nil {
		t.Fatalf("%s\n%v", &out, err)
	}
	t.Cleanup(func() { img.Close() })
	if got := strings.Count(out.String(), "  CACHED"); got != cached {
		t.Fatalf("got %d cached steps, expected %d\n%s", got, cached, &out)
	}
	fs, err := vfs.Load(img.RootFS())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	return img, fs
}

func verifyFile(t *testing.T, fs *vfs.FS, file, want string) {
	t.Helper()
	b, err := fs.ReadFile(file)
	if err != nil || string(b) != want {
		t.Fatalf("read %s: got %q, %v, want %q", file, b, err, want)
	}
}

func verifyAbsent(t *testing.T, fs *vfs.FS, files ...string) {
	t.Helper()
	for _, name := range files {
		if _, err := fs.Lookup(name, false); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("unexpected %s: %v", name, err)
		}
	}
}

func TestBuildStages(t *testing.T) {
	opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir(), Args: map[string]string{"MESSAGE": "value"}, Platform: "linux/arm64"}
	put(t, opts.Context, "Containerfile", `ARG BASE=scratch
ARG MESSAGE=default
FROM $BASE AS source
ARG MESSAGE
ENV TEXT=$MESSAGE
WORKDIR /src
COPY data/ .
FROM source AS changed
COPY extra /src/msg
FROM scratch AS unused
RUN false
FROM scratch
COPY --from=0 --chown=123:456 --chmod=0755 /src/msg /first
COPY --from=changed /src /second
ARG TARGETARCH
ENV ARCH=$TARGETARCH
LABEL arch="$ARCH"
EXPOSE 80-81 53/udp
USER 123
SHELL ["/bin/ash","-c"]
ENTRYPOINT echo hello
CMD ["world"]
`)
	put(t, opts.Context, "data/msg", "initial")
	put(t, opts.Context, "extra", "altered")
	put(t, opts.Context, ".dockerignore", "data/*\n!data/msg\n")
	put(t, opts.Context, "data/skip", "ignored")
	img, fs := buildImage(t, opts, 0)
	verifyFile(t, fs, "/first", "initial")
	verifyFile(t, fs, "/second/msg", "altered")
	verifyAbsent(t, fs, "/second/skip", "/src")
	n, err := fs.Lookup("/first", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Stat(); got.UID != 123 || got.GID != 456 || got.Mode&0777 != 0755 {
		t.Fatalf("copy metadata: %+v", got)
	}
	cfg := img.Config()
	if !slices.Equal(cfg.Env, []string{"ARCH=arm64"}) || cfg.Labels["arch"] != "arm64" || cfg.User != "123" ||
		!slices.Equal(cfg.Entrypoint, []string{"/bin/ash", "-c", "echo hello"}) || !slices.Equal(cfg.Cmd, []string{"world"}) {
		t.Fatalf("configuration: %+v", cfg)
	}
	for _, p := range []string{"80/tcp", "81/tcp", "53/udp"} {
		if _, ok := cfg.ExposedPorts[p]; !ok {
			t.Errorf("missing port %s", p)
		}
	}
	put(t, opts.Context, "data/skip", "different")
	again, _ := buildImage(t, opts, 5)
	if again.Digest() != img.Digest() {
		t.Fatal("identical cache hit changed the image digest")
	}
	put(t, opts.Context, "extra", "updated")
	_, fs = buildImage(t, opts, 3)
	verifyFile(t, fs, "/second/msg", "updated")
	opts.Target = "changed"
	changed, _ := buildImage(t, opts, 3)
	if cfg := changed.Config(); !slices.Equal(cfg.Env, []string{"TEXT=value"}) || cfg.WorkingDir != "/src" {
		t.Fatalf("inheritance: %+v", cfg)
	}
	opts.Platform = "linux/amd64"
	buildImage(t, opts, 0)
}

func TestBuildRun(t *testing.T) {
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir(), Tags: []string{"local/result:test"}, Platform: platform}
			base, err := oci.Import(t.Context(), testguest.RootFSFor(t, platform), "local/base:test", oci.Options{Home: opts.Home, Platform: platform})
			if err != nil {
				t.Fatal(err)
			}
			base.Close()
			put(t, opts.Context, "Dockerfile", `FROM local/base:test
WORKDIR /build
ARG WORD=initial
RUN --mount=type=cache,target=/cache,id=test,sharing=locked echo "$WORD" >> /cache/log && cp /cache/log log
COPY --chown=root:root *.txt .
RUN ["sh", "-c", "test ! -d /cache && cat *.txt >> log"]
CMD ["cat", "log"]
`)
			put(t, opts.Context, "input.txt", "one")
			_, fs := buildImage(t, opts, 0)
			verifyFile(t, fs, "/build/log", "initial\none")
			verifyAbsent(t, fs, "/cache", "/run/host", "/sys/devices", "/proc/net")
			buildImage(t, opts, 4)
			put(t, opts.Context, "input.txt", "two")
			_, fs = buildImage(t, opts, 2)
			verifyFile(t, fs, "/build/log", "initial\ntwo")
			opts.Args = map[string]string{"WORD": "next"}
			_, fs = buildImage(t, opts, 1)
			verifyFile(t, fs, "/build/log", "initial\nnext\ntwo")
			opts.NoCache = true
			current, fs := buildImage(t, opts, 0)
			verifyFile(t, fs, "/build/log", "initial\nnext\nnext\ntwo")
			put(t, opts.Context, "Dockerfile", "FROM local/base:test\nRUN exit 31\n")
			if _, err = Build(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "Dockerfile:2: RUN: exit code 31") {
				t.Fatalf("error without step location: %v", err)
			}
			if ok, err := Prune(opts.Home); err != nil || !ok {
				t.Fatalf("prune: %t %v", ok, err)
			}
			saved, err := oci.Pull(t.Context(), opts.Tags[0], oci.Options{Home: opts.Home, Platform: platform, Pull: oci.PullNever})
			if err != nil {
				t.Fatal(err)
			}
			defer saved.Close()
			if saved.Digest() != current.Digest() {
				t.Fatal("failed build replaced published image")
			}
		})
	}
}

func TestBuildLocalAddAndLinks(t *testing.T) {
	opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir()}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "file", Mode: 0644, Size: 3}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte("tar"))
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	put(t, opts.Context, "Dockerfile", "FROM scratch\nADD payload.tar.gz /payload\nCOPY data/ /out\n")
	put(t, opts.Context, "payload.tar.gz", buf.String())
	put(t, opts.Context, "data/file", "text")
	if runtime.GOOS != "windows" {
		if err := os.Symlink("file", filepath.Join(opts.Context, "data/link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(opts.Context, "data/file"), filepath.Join(opts.Context, "data/hard")); err != nil {
			t.Fatal(err)
		}
	}
	_, fs := buildImage(t, opts, 0)
	verifyFile(t, fs, "/payload/file", "tar")
	verifyFile(t, fs, "/out/file", "text")
	if runtime.GOOS != "windows" {
		if link, err := fs.Readlink("/out/link"); err != nil || link != "file" {
			t.Fatalf("symlink: %q %v", link, err)
		}
		a, _ := fs.Lookup("/out/file", true)
		b, err := fs.Lookup("/out/hard", true)
		if err != nil || a.Stat().Ino != b.Stat().Ino {
			t.Errorf("hardlink: %v", err)
		}
	}
}

func TestBuildCacheLeases(t *testing.T) {
	home := storage.Home(t.TempDir())
	dir := home.Path("build")
	release, err := beginBuild(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if ok, err := Prune(home); err != nil || ok {
		t.Fatalf("pruned active build: %t %v", ok, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b := builder{cache: dir, ctx: ctx}
	m := &instructions.Mount{CacheID: "example", CacheSharing: instructions.MountSharingPrivate}
	first, l, err := b.mountDir(m)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	second, l2, err := b.mountDir(m)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if first == second {
		t.Fatal("concurrent private mounts share a directory")
	}
	m.CacheSharing = instructions.MountSharingLocked
	cancel()
	if _, _, err := b.mountDir(m); !errors.Is(err, context.Canceled) {
		t.Fatalf("lock wait cancellation: %v", err)
	}
}

func TestBuildHomeInsideContext(t *testing.T) {
	for _, home := range []string{".podkit", "."} {
		dir := t.TempDir()
		opts := Options{Home: storage.Home(filepath.Join(dir, home)), Context: dir}
		put(t, dir, "Dockerfile", "FROM scratch\nCOPY . /src\n")
		put(t, dir, "marker", "ok")
		buildImage(t, opts, 0)
		_, fs := buildImage(t, opts, 1)
		verifyFile(t, fs, "/src/marker", "ok")
		verifyAbsent(t, fs, "/src/.podkit", "/src/build", "/src/oci")
	}
}

type cancelOnOutput struct{ cancel context.CancelFunc }

func (w cancelOnOutput) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("started\n")) {
		w.cancel()
	}
	return len(p), nil
}

func TestBuildCancellation(t *testing.T) {
	opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir(), Platform: "linux/arm64"}
	base, err := oci.Import(t.Context(), testguest.Open(t), "local/start", oci.Options{Home: opts.Home, Platform: opts.Platform})
	if err != nil {
		t.Fatal(err)
	}
	base.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts.Output = cancelOnOutput{cancel}
	put(t, opts.Context, "Dockerfile", "FROM local/start\nRUN --mount=type=cache,target=/cache,sharing=locked echo started && sleep 5\n")
	if _, err := Build(ctx, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run: %v", err)
	}
	steps, err := os.ReadDir(opts.Home.Path("build/steps"))
	if err != nil || len(steps) > 0 {
		t.Fatalf("cancelled step recorded: %v %v", steps, err)
	}
	if ok, err := Prune(opts.Home); !ok || err != nil {
		t.Fatalf("active lease after cancellation: %v %v", ok, err)
	}
}

func TestBuildBaseImage(t *testing.T) {
	var calls atomic.Int64
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	defer registry.Close()
	ref := registry.Listener.Addr().String() + "/base:tag"
	opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir(), Platform: "linux/arm64"}
	base := Options{Home: opts.Home, Context: t.TempDir(), Platform: opts.Platform, Tags: []string{ref}}
	put(t, base.Context, "Dockerfile", "FROM scratch\nCOPY data /value\n")
	put(t, opts.Context, "Dockerfile", "FROM "+ref+"\nWORKDIR /app\n")
	for _, value := range []string{"first", "second"} {
		put(t, base.Context, "data", value)
		buildImage(t, base, 0)
		_, fs := buildImage(t, opts, 0)
		verifyFile(t, fs, "/value", value)
		buildImage(t, opts, 1)
	}
	if calls.Load() != 0 {
		t.Fatal("cached base contacted registry")
	}
	opts.Pull = true
	if _, err := Build(t.Context(), opts); err == nil || calls.Load() == 0 {
		t.Fatalf("--pull did not fetch missing remote base: %v", err)
	}
}

func TestBuildInvalidInstructions(t *testing.T) {
	opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir()}
	for _, line := range []string{
		"UNKNOWN arg", "VOLUME /tmp", "RUN --mount=type=secret,id=mysecret echo no",
		"COPY --from=unknown /file /file", "ADD https://example.invalid/file /app",
		"COPY --chmod=0999 data /app", "COPY missing /file", "EXPOSE 65536",
	} {
		put(t, opts.Context, "Dockerfile", "FROM scratch\n"+line+"\n")
		if _, err := Build(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "Dockerfile:2:") {
			t.Errorf("expected line error for %q, got %v", line, err)
		}
	}
}

func TestBuildCheckpointRefresh(t *testing.T) {
	b := &builder{Options: Options{Output: &bytes.Buffer{}}, cache: t.TempDir(), ctx: t.Context()}
	finish, err := beginBuild(b.cache)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	step := func(content string) *stage {
		t.Helper()
		s := &stage{}
		if err := b.cached(s, "RUN", "same key", func(fs *vfs.FS) error {
			return fs.WriteFile("/out", []byte(content), 0644)
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	step("first")
	lazy := step("unused")
	if lazy.fs != nil {
		t.Fatal("cache hit loaded an intermediate root")
	}
	b.NoCache = true
	step("replacement")
	b.NoCache = false
	for stage, want := range map[*stage]string{lazy: "first", step("unused"): "replacement"} {
		fs, err := stage.files()
		if err != nil {
			t.Fatal(err)
		}
		verifyFile(t, fs, "/out", want)
	}
}

func TestBuildExportCache(t *testing.T) {
	opts := Options{Home: storage.Home(t.TempDir()), Context: t.TempDir(), Platform: "linux/arm64"}
	build := func(export bool) string {
		t.Helper()
		var out bytes.Buffer
		opts.Output = &out
		img, err := Build(t.Context(), opts)
		if err != nil {
			t.Fatalf("%s\n%v", &out, err)
		}
		defer img.Close()
		if img.Platform() != opts.Platform || strings.Contains(out.String(), "Exporting image") != export {
			t.Fatalf("expected export=%t for %s, got %s\n%s", export, opts.Platform, img.Platform(), &out)
		}
		for _, tag := range opts.Tags {
			info, err := oci.InspectImagePlatform(opts.Home, tag, opts.Platform)
			if err != nil || info.Digest != img.Digest() {
				t.Fatalf("tag %s: %+v, %v", tag, info, err)
			}
		}
		return img.Digest()
	}
	const recipe = "FROM scratch\nCMD [\"first\"]\n"
	put(t, opts.Context, "Dockerfile", recipe)
	first := build(true)
	opts.Tags = []string{"local/cache:test", "local/cache:latest"}
	if build(false) != first {
		t.Fatal("retagging changed the image")
	}
	put(t, opts.Context, "Dockerfile", "FROM scratch\nCMD [\"second\"]\n")
	if build(true) == first {
		t.Fatal("metadata-only change reused the previous image")
	}
	put(t, opts.Context, "Dockerfile", recipe)
	if build(false) != first {
		t.Fatal("original image was not restored")
	}
	opts.Platform = "linux/amd64"
	if build(true) == first {
		t.Fatal("reused another platform's image")
	}
	opts.Platform = "linux/arm64"
	if _, err := oci.RemoveImage(opts.Home, first); err != nil {
		t.Fatal(err)
	}
	if build(true) != first {
		t.Fatal("re-export after removal changed the digest")
	}
	opts.NoCache = true
	build(true)
	opts.NoCache = false
	build(false)
}

func TestCopyLargeFile(t *testing.T) {
	dir := t.TempDir()
	data := strings.Repeat("a", 2*copyBufferSize+1)
	put(t, dir, "input", data)
	b := &builder{ctx: t.Context(), source: vfs.New()}
	defer b.source.Close()
	if err := b.source.Mount(dir, "/context", true); err != nil {
		t.Fatal(err)
	}
	var input copyInput
	if err := b.collect(b.source, "/context/input", "/input", "", &input, map[uint64]string{}); err != nil {
		t.Fatal(err)
	}
	entry := input.Entries[0]
	if entry.data != nil {
		t.Fatal("cache lookup retained the file contents")
	}
	fs := vfs.New()
	defer fs.Close()
	if err := b.writeEntry(fs, "/out", entry); err != nil {
		t.Fatal(err)
	}
	verifyFile(t, fs, "/out", data)
	for _, changed := range []string{data[:len(data)-1] + "b", data + "b", data[:copyBufferSize]} {
		put(t, dir, "input", changed)
		if err := b.writeEntry(fs, "/out", entry); err == nil || !strings.Contains(err.Error(), "changed during copy") {
			t.Fatalf("copied different bytes under the original digest: %v", err)
		}
	}
}

func BenchmarkBuildCachedCopy(b *testing.B) {
	opts := Options{Home: storage.Home(b.TempDir()), Context: b.TempDir()}
	const size = 8 << 20
	put(b, opts.Context, "Dockerfile", "FROM scratch\nCOPY data /data\n")
	put(b, opts.Context, "data", strings.Repeat("a", size))
	build := func() {
		img, err := Build(b.Context(), opts)
		if err != nil {
			b.Fatal(err)
		}
		img.Close()
	}
	build()
	b.SetBytes(size)
	for b.Loop() {
		build()
	}
}
