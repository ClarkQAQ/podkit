package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/ClarkQAQ/podkit/storage/snapshot"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestPlatformCache(t *testing.T) {
	r := newPullRegistry(t)
	home := storage.Home(t.TempDir())
	host, other := podkit.HostPlatform(), podkit.LinuxAMD64
	if host == other {
		other = podkit.LinuxARM64
	}
	native, _ := r.manifest(t, "linux", strings.TrimPrefix(host, "linux/"), "native")
	foreign, _ := r.manifest(t, "linux", strings.TrimPrefix(other, "linux/"), "foreign")
	idx := r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{foreign, native},
	})
	r.tag(idx)
	tag := r.ref.Name()
	index := r.ref.Context().Digest(idx.Digest.String()).Name()
	check := func(ref, platform string, policy PullPolicy, want v1.Descriptor) {
		t.Helper()
		img, err := Pull(t.Context(), ref, Options{Home: home, Platform: platform, Pull: policy})
		if err != nil {
			t.Error(err)
			return
		}
		defer img.Close()
		if img.Platform() != "linux/"+want.Platform.Architecture || img.Digest() != want.Digest.String() {
			t.Errorf("%s (%s): got %s %s, want %v", ref, platform, img.Platform(), img.Digest(), want)
		}
	}
	check(tag, other, PullMissing, foreign)
	n := r.requests.Load()
	for _, ref := range []string{tag, index} {
		if _, err := Pull(t.Context(), ref, Options{Home: home, Pull: PullNever}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial index selected the wrong host platform: %v", err)
		}
		if _, err := RemoveImage(home, ref); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("removed the other platform on a host miss: %v", err)
		}
	}
	digest := r.ref.Context().Digest(foreign.Digest.String()).Name()
	check(digest, "", PullNever, foreign)
	if _, err := Pull(t.Context(), digest, Options{Home: home, Platform: host, Pull: PullNever}); err == nil {
		t.Fatal("accepted mismatched manifest digest")
	}
	if r.requests.Load() != n {
		t.Fatal("offline lookup contacted registry")
	}
	check(tag, "", PullMissing, native)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { check(tag, host, PullAlways, native) })
		wg.Go(func() { check(tag, other, PullAlways, foreign) })
	}
	wg.Wait()
	if r.layers.Load() != 2 {
		t.Fatalf("downloaded %d layers, want 2", r.layers.Load())
	}
	n = r.requests.Load()
	for _, ref := range []string{tag, index} {
		check(ref, "", PullNever, native)
		check(ref, other, PullNever, foreign)
		for p, want := range map[string]v1.Descriptor{host: native, other: foreign} {
			info, err := InspectImagePlatform(home, ref, p)
			if err != nil || info.Platform != p || info.Digest != want.Digest.String() {
				t.Fatalf("inspect %s (%s): %+v, %v", ref, p, info, err)
			}
		}
	}
	if removed, err := RemoveImagePlatform(home, tag, other); err != nil || removed.Deleted != foreign.Digest.String() {
		t.Fatalf("rmi: %+v %v", removed, err)
	}
	check(index, "", PullNever, native)
	check(tag, "", PullNever, native)
	if _, err := InspectImagePlatform(home, index, other); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale index alias: %v", err)
	}
	if r.requests.Load() != n {
		t.Fatal("offline management contacted registry")
	}
}

func TestPlatformArchiveRoundTrip(t *testing.T) {
	root := archiveBytes(t, layerRecord{"version", tar.TypeReg, "test"})
	home := storage.Home(t.TempDir())
	const tag = "test.dev/app:v1"
	digests := make(map[string]string)
	for _, p := range []string{"amd64", "arm64", ""} {
		img, err := Import(t.Context(), bytes.NewReader(root), tag, Options{Home: home, Platform: p})
		if err != nil {
			t.Fatal(err)
		}
		img.Close()
		want := "linux/" + p
		if p == "" {
			want = podkit.HostPlatform()
			if img.Digest() != digests[want] {
				t.Fatalf("bare tar: got %s, want %s", img.Digest(), digests[want])
			}
		}
		if img.Platform() != want {
			t.Fatalf("bare tar: got %s, want %s", img.Platform(), want)
		}
		digests[want] = img.Digest()
	}
	if digests[podkit.LinuxARM64] == digests[podkit.LinuxAMD64] {
		t.Fatal("different platforms produced the same digest")
	}
	dst := storage.Home(t.TempDir())
	for p, digest := range digests {
		var buf bytes.Buffer
		if err := Save(t.Context(), tag, &buf, Options{Home: home, Platform: p, Pull: PullNever}); err != nil {
			t.Fatal(err)
		}
		for _, open := range []func() (*Image, error){
			func() (*Image, error) { return Read(bytes.NewReader(buf.Bytes())) },
			func() (*Image, error) { return Load(t.Context(), bytes.NewReader(buf.Bytes()), Options{Home: dst}) },
			func() (*Image, error) {
				return Pull(t.Context(), tag, Options{Home: dst, Platform: p, Pull: PullNever})
			},
		} {
			img, err := open()
			if err != nil {
				t.Fatal(err)
			}
			img.Close()
			if img.Platform() != p || img.Digest() != digest {
				t.Fatalf("archive round trip: %s %s, want %s %s", img.Platform(), img.Digest(), p, digest)
			}
		}
		other := podkit.LinuxAMD64
		if p == other {
			other = podkit.LinuxARM64
		}
		if _, err := ReadPlatform(bytes.NewReader(buf.Bytes()), other); err == nil {
			t.Fatal("accepted wrong archive platform")
		}
		if _, err := Load(t.Context(), bytes.NewReader(buf.Bytes()), Options{Home: dst, Platform: other}); err == nil {
			t.Fatal("imported wrong archive platform")
		}
	}
	for p, digest := range digests {
		info, err := InspectImagePlatform(dst, tag, p)
		if err != nil || info.Digest != digest {
			t.Fatalf("inspect %s: %+v, %v", p, info, err)
		}
	}
}

func TestContainerPlatformBinding(t *testing.T) {
	home := storage.Home(t.TempDir())
	r := newPullRegistry(t)
	foreign := podkit.LinuxAMD64
	if podkit.HostPlatform() == foreign {
		foreign = podkit.LinuxARM64
	}
	d, _ := r.manifest(t, "linux", strings.TrimPrefix(foreign, "linux/"), "single")
	r.tag(r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{d},
	}))
	opts := Options{Home: home, Name: "first"}
	vm, _, err := Open(t.Context(), r.ref.Name(), opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil || vm.Platform() != foreign {
		t.Fatalf("initial platform %s: %v", vm.Platform(), err)
	}
	n := r.requests.Load()
	if err := RenameContainer(home, "first", "next"); err != nil {
		t.Fatal(err)
	}
	c, err := InspectContainer(home, "next")
	if err != nil || c.Platform != foreign || c.Digest != d.Digest.String() {
		t.Fatalf("renamed binding: %+v %v", c, err)
	}
	opts.Name, opts.Pull = "next", PullAlways
	if _, _, err := Open(t.Context(), "", opts, podkit.Config{Platform: podkit.HostPlatform()}); err == nil {
		t.Fatal("allowed guest architecture switch")
	}
	opts.Platform = foreign
	if _, _, err := Open(t.Context(), "", opts, podkit.Config{Platform: podkit.HostPlatform()}); err == nil {
		t.Fatal("conflicting SDK arguments")
	}
	opts.Platform, opts.Pull = "", PullNever
	vm, _, err = Open(t.Context(), "", opts, podkit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Close(); err != nil || vm.Platform() != foreign || n != r.requests.Load() {
		t.Fatalf("restart %s: %v (%d requests)", vm.Platform(), err, r.requests.Load()-n)
	}
}

func TestNestedIndexWithoutPlatform(t *testing.T) {
	r := newPullRegistry(t)
	home := storage.Home(t.TempDir())
	arm, _ := r.manifest(t, "linux", "arm64", "arm")
	amd, _ := r.manifest(t, "linux", "amd64", "amd")
	arm.Platform = nil
	amd.Platform = nil
	nested := r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{arm, amd},
	})
	r.tag(r.add(t, types.OCIImageIndex, v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{nested},
	}))
	img, err := Pull(t.Context(), r.ref.Name(), Options{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if img.Platform() != podkit.HostPlatform() || r.layers.Load() != 1 {
		t.Fatalf("selected %s, downloaded %d layers", img.Platform(), r.layers.Load())
	}
}

// Both containers use the same tag, share a store and remain alive together.
// Reopening by name must retain their separate images and writable layers.
func TestPlatformContainers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const tag = "local/alpine:dual"
	home := storage.Home(t.TempDir())
	guests := []struct {
		arch, machine string
		vm            *podkit.VM
		proc          *podkit.Process
		err           error
	}{
		{arch: "amd64", machine: "x86_64"},
		{arch: "arm64", machine: "aarch64"},
	}
	for _, g := range guests {
		img, err := Import(ctx, testguest.RootFSFor(t, g.arch), tag, Options{Home: home, Platform: g.arch})
		if err != nil {
			t.Fatal(err)
		}
		img.Close()
	}
	const script = `trap 'echo trapped >>/tmp/owner; exit 5' TERM
m=$(uname -m)
echo "$m" >/tmp/owner
echo "$m"
read token`
	var wg sync.WaitGroup
	for i := range guests {
		g := &guests[i]
		wg.Go(func() {
			opts := Options{Home: home, Name: g.arch, Pull: PullNever, Args: []string{"sh", "-ec", script}}
			var cmd podkit.Command
			g.vm, cmd, g.err = Open(ctx, tag, opts, podkit.Config{Platform: g.arch})
			if g.err == nil {
				g.proc, g.err = g.vm.Spawn(ctx, cmd)
			}
		})
	}
	wg.Wait()
	for _, g := range guests {
		if g.vm != nil {
			defer g.vm.Close()
		}
	}
	for _, g := range guests {
		if g.err != nil {
			t.Fatal(g.err)
		}
		line := make([]byte, len(g.machine)+1)
		if _, err := io.ReadFull(g.proc.Stdout, line); err != nil || string(line) != g.machine+"\n" {
			t.Fatalf("%s: uname %q: %v", g.arch, line, err)
		}
	}
	for _, g := range guests {
		if err := g.proc.Signal("TERM"); err != nil {
			t.Fatal(err)
		}
		if status, err := g.proc.Wait(); err != nil || status.ExitCode != 5 {
			t.Fatalf("%s: %+v, %v", g.arch, status, err)
		}
		if err := g.vm.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range guests {
		opts := Options{Home: home, Name: g.arch, Pull: PullNever, Args: []string{"cat", "/tmp/owner"}}
		vm, cmd, err := Open(ctx, "", opts, podkit.Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer vm.Close()
		out, err := vm.Exec(ctx, cmd, nil)
		if err != nil || out.ExitCode != 0 || string(out.Stdout) != g.machine+"\ntrapped\n" || vm.Platform() != "linux/"+g.arch {
			t.Fatalf("%s: platform %s output %q, %v", g.arch, vm.Platform(), out.Stdout, err)
		}
	}
}

func TestPlatformLiveSnapshot(t *testing.T) {
	for _, tc := range []struct{ platform, other, machine, feature string }{
		{podkit.LinuxARM64, podkit.LinuxAMD64, "aarch64", "asimd"},
		{podkit.LinuxAMD64, podkit.LinuxARM64, "x86_64", "sse2"},
	} {
		t.Run(tc.machine, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			vm, err := podkit.Open(ctx, podkit.Config{Platform: tc.platform, CPUs: 2, RootFS: testguest.RootFSFor(t, tc.platform)})
			if err != nil {
				t.Fatal(err)
			}
			defer vm.Close()
			proc, err := vm.Spawn(ctx, podkit.Command{Path: "sh", Args: []string{"-ec", "printf ready; read token; echo restored-$token; uname -sm; cat /proc/cpuinfo"}, PTY: true, DetachID: "session"})
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Close()
			var ready [5]byte
			if _, err := io.ReadFull(proc.Stdout, ready[:]); err != nil || string(ready[:]) != "ready" {
				t.Fatalf("shell ready: %q, %v", ready, err)
			}
			saved, err := vm.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := vm.Close(); err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			if err := saved.Encode(&b); err != nil {
				t.Fatal(err)
			}
			img, err := snapshot.Decode(b.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []podkit.Config{{Restore: img, Platform: tc.other}, {Restore: img, CPUs: 1}} {
				if v, err := podkit.Open(ctx, bad); err == nil {
					v.Close()
					t.Fatal("accepted snapshot with incompatible platform or CPU count")
				}
			}
			resumed, err := podkit.Open(ctx, podkit.Config{Restore: img, Interpret: true})
			if err != nil {
				t.Fatal(err)
			}
			defer resumed.Close()
			if resumed.Platform() != tc.platform {
				t.Fatalf("restored %s, want %s", resumed.Platform(), tc.platform)
			}
			p, err := resumed.Attach(ctx, proc.SessionID, 0, 0, true)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if _, err := io.WriteString(p.Stdin, "ok\n"); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(p.Stdout)
			status, waitErr := p.Wait()
			out := strings.ReplaceAll(string(data), "\r\n", "\n")
			if err != nil || waitErr != nil || status.ExitCode != 0 || !strings.Contains(out, "restored-ok\nLinux "+tc.machine+"\n") ||
				strings.Count(out, "processor\t: ") != 2 || strings.Count(out, tc.feature) != 2 {
				t.Fatalf("snapshot resume: %+v, %v %v output %q", status, err, waitErr, out)
			}
		})
	}
}
