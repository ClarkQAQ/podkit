package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/storage"
)

func archiveBytes(t *testing.T, records ...layerRecord) []byte {
	t.Helper()
	r, err := fixtureLayer(t, records...).Uncompressed()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func foreignTar(t *testing.T, records ...layerRecord) *io.SectionReader {
	t.Helper()
	r := bytes.NewReader(archiveBytes(t, records...))
	return io.NewSectionReader(r, 0, r.Size())
}

func foreignGzip(t *testing.T, b []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestImportRawTar(t *testing.T) {
	opts := Options{Home: storage.Home(t.TempDir()), Pull: PullNever}
	data := archiveBytes(t, layerRecord{"./bin/sh", tar.TypeReg, "shell"})
	img, err := Load(t.Context(), bytes.NewBuffer(foreignGzip(t, data)), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	wantTag := name.DefaultRegistry + "/local/import:" + strings.TrimPrefix(img.Digest(), "sha256:")[:12]
	if !slices.Equal(img.References(), []string{wantTag}) || !slices.Equal(img.config.Cmd, []string{"/bin/sh"}) {
		t.Fatalf("refs = %v, cmd = %v", img.References(), img.config.Cmd)
	}
	again, err := Import(t.Context(), bytes.NewReader(data), "local/dev", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if img.Digest() != again.Digest() || !slices.Equal(again.References(), []string{name.DefaultRegistry + "/local/dev:latest"}) {
		t.Fatalf("repeat import = %v, %v", again.Digest(), again.References())
	}
	for _, ref := range append(again.References(), wantTag) {
		got, err := Pull(t.Context(), ref, opts)
		if err != nil {
			t.Fatal(err)
		}
		got.Close()
		if got.Digest() != img.Digest() {
			t.Fatalf("cached %s = %v", ref, got.Digest())
		}
	}
}

func TestImportDockerTar(t *testing.T) {
	base := archiveBytes(t, layerRecord{"old", tar.TypeReg, "old"})
	upper := archiveBytes(t, layerRecord{".wh.old", tar.TypeReg, ""}, layerRecord{"new", tar.TypeReg, "kept"})
	baseID, _, _ := v1.SHA256(bytes.NewReader(base))
	upperID, _, _ := v1.SHA256(bytes.NewReader(upper))
	config := fmt.Sprintf(`{"os":"linux","architecture":"arm64",
		"config":{"Entrypoint":["/run"],"Cmd":["server"],"Env":["A=B"],"WorkingDir":"/work"},
		"rootfs":{"type":"layers","diff_ids":[%q,%q]}}`, baseID, upperID)
	file := foreignTar(t,
		layerRecord{"upper.tar.gz", tar.TypeReg, string(foreignGzip(t, upper))},
		layerRecord{"./base.tar", tar.TypeReg, string(base)},
		layerRecord{"amd.json", tar.TypeReg, `{"os":"linux","architecture":"amd64"}`},
		layerRecord{"arm.json", tar.TypeReg, config},
		layerRecord{"./manifest.json", tar.TypeReg, `[
			{"Config":"amd.json","RepoTags":["test.dev/amd:latest"],"Layers":["not-included"]},
			{"Config":"arm.json","RepoTags":["test.dev/app:v1","test.dev/app","test.dev/app:latest"],"Layers":["base.tar","upper.tar.gz"]}
		]`})
	img, err := Load(t.Context(), file, Options{Home: storage.Home(t.TempDir()), Platform: "linux/arm64"})
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if refs := img.References(); !slices.Equal(refs, []string{"test.dev/app:v1", "test.dev/app:latest"}) {
		t.Fatalf("tags = %v", refs)
	}
	c := img.config
	if !slices.Equal(c.Entrypoint, []string{"/run"}) || !slices.Equal(c.Cmd, []string{"server"}) || !slices.Equal(c.Env, []string{"A=B"}) || c.WorkingDir != "/work" {
		t.Fatalf("configuration = %+v", c)
	}
	fs, err := vfs.Load(img.RootFS())
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if _, err := fs.Lookup("/old", false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("whiteout: %v", err)
	}
	if data, err := fs.ReadFile("/new"); err != nil || string(data) != "kept" {
		t.Fatalf("new = %q, %v", data, err)
	}
}

func TestImportOCITar(t *testing.T) {
	layer := archiveBytes(t, layerRecord{"version", tar.TypeReg, "1"})
	h, n, err := v1.SHA256(bytes.NewReader(layer))
	if err != nil {
		t.Fatal(err)
	}
	var records []layerRecord
	add := func(media types.MediaType, v any) v1.Descriptor {
		raw, d, err := jsonBlob(media, v)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, layerRecord{blobPath(d.Digest), tar.TypeReg, string(raw)})
		return d
	}
	cfg := add(types.OCIConfigJSON, v1.ConfigFile{Architecture: "arm64", OS: "linux", RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{h}}})
	manifest := add(types.OCIManifestSchema1, v1.Manifest{SchemaVersion: 2, Config: cfg, Layers: []v1.Descriptor{{Digest: h, Size: n, MediaType: types.OCIUncompressedLayer}}})
	other := manifest
	other.Platform = &v1.Platform{Architecture: "amd64", OS: "linux"}
	other.Digest = h
	nested := add(types.OCIImageIndex, v1.IndexManifest{SchemaVersion: 2, Manifests: []v1.Descriptor{other, manifest}})
	alias := nested
	nested.Annotations = map[string]string{imageName: "test.dev/app:v1", "org.opencontainers.image.ref.name": "v1"}
	alias.Annotations = map[string]string{"org.opencontainers.image.ref.name": "test.dev/app:latest"}
	index, _, err := jsonBlob(types.OCIImageIndex, v1.IndexManifest{SchemaVersion: 2, Manifests: []v1.Descriptor{nested, alias}})
	if err != nil {
		t.Fatal(err)
	}
	records = append(records,
		layerRecord{"oci-layout", tar.TypeReg, `{"imageLayoutVersion":"1.0.0"}`},
		layerRecord{"index.json", tar.TypeReg, string(index)},
		layerRecord{blobPath(h), tar.TypeReg, string(layer)})
	img, refs, err := importArchive(t.Context(), t.TempDir(), foreignTar(t, records...), "", Options{Platform: "linux/arm64"})
	if err != nil {
		t.Fatal(err)
	}
	if img.digest != manifest.Digest.String() || !slices.Equal(refs, []string{"test.dev/app:v1", "test.dev/app:latest"}) {
		t.Fatalf("image = %s, %v", img.digest, refs)
	}
	for _, key := range []string{"io.linlet.source.digest", "io.unkernel.source.digest"} {
		t.Run(key, func(t *testing.T) {
			legacy := slices.Clone(records)
			digest := "sha256:" + strings.Repeat("a", 64)
			raw, _, err := jsonBlob(types.OCIImageIndex, v1.IndexManifest{
				SchemaVersion: 2,
				Manifests:     []v1.Descriptor{manifest},
				Annotations:   map[string]string{key: digest},
			})
			if err != nil {
				t.Fatal(err)
			}
			for i := range legacy {
				if legacy[i].name == "index.json" {
					legacy[i].value = string(raw)
				}
			}
			saved, err := Read(foreignTar(t, legacy...))
			if err != nil {
				t.Fatal(err)
			}
			defer saved.Close()
			loaded, err := Load(t.Context(), foreignTar(t, legacy...), Options{Home: storage.Home(t.TempDir())})
			if err != nil {
				t.Fatal(err)
			}
			defer loaded.Close()
			if saved.Digest() != digest || loaded.Digest() != digest {
				t.Fatalf("legacy digest: read %s, loaded %s", saved.Digest(), loaded.Digest())
			}
		})
	}
	layer[512] ^= 1
	records[len(records)-1].value = string(layer)
	if _, _, err := importArchive(t.Context(), t.TempDir(), foreignTar(t, records...), "", Options{Platform: "linux/arm64"}); err == nil || !strings.Contains(err.Error(), h.String()) {
		t.Fatalf("corrupt layer: %v", err)
	}
}

func TestImportArchiveErrors(t *testing.T) {
	badLayer := archiveBytes(t, layerRecord{"bad", tar.TypeReg, "invalid"})
	badCfg := `{"os":"linux","architecture":"arm64","rootfs":{"type":"layers","diff_ids":["sha256:` + strings.Repeat("0", 64) + `"]}}`
	const cfg = `{"os":"linux","architecture":"arm64"}`
	for _, tt := range []struct{ manifest, want string }{
		{`[{"Config":"amd"}]`, "no linux/arm64"},
		{`[{"Config":"arm"},{"Config":"other"}]`, "multiple linux/arm64"},
		{`[{"Config":"arm","Layers":["missing.tar"]}]`, "missing.tar"},
		{`[{"Config":"bad.json","Layers":["bad.tar"]}]`, "does not match"},
	} {
		file := foreignTar(t, layerRecord{"manifest.json", tar.TypeReg, tt.manifest},
			layerRecord{"bad.json", tar.TypeReg, badCfg}, layerRecord{"bad.tar", tar.TypeReg, string(badLayer)},
			layerRecord{"amd", tar.TypeReg, `{"os":"linux","architecture":"amd64"}`},
			layerRecord{"arm", tar.TypeReg, cfg}, layerRecord{"other", tar.TypeReg, `{"os":"linux","architecture":"arm64","config":{"Cmd":["echo"]}}`})
		if _, _, err := importArchive(t.Context(), t.TempDir(), file, "", Options{Platform: "linux/arm64"}); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", tt.manifest, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := importArchive(ctx, t.TempDir(), foreignTar(t), "", Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
