package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// The merged layer has its own OCI manifest. Retain the source platform
// digest separately so a round trip can satisfy existing container bindings.
const sourceDigest = "io.podkit.source.digest"
const imageName = "io.containerd.image.name"

func blobPath(h v1.Hash) string {
	return "blobs/" + h.Algorithm + "/" + h.Hex
}

func jsonBlob(media types.MediaType, obj any) ([]byte, v1.Descriptor, error) {
	data, err := json.Marshal(obj)
	if err != nil {
		return nil, v1.Descriptor{}, err
	}
	h, n, err := v1.SHA256(bytes.NewReader(data))
	return data, v1.Descriptor{MediaType: media, Digest: h, Size: n}, err
}

type countingWriter struct {
	io.Writer
	n int64
}

func (w *countingWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.n += int64(n)
	return n, err
}

type imageMetadata struct {
	raw, manifest []byte
	config, desc  v1.Descriptor
}

func singleLayer(platform string, cfg v1.Config, h v1.Hash, n int64) (imageMetadata, error) {
	layer := v1.Descriptor{MediaType: types.OCIUncompressedLayer, Digest: h, Size: n}
	arch := strings.TrimPrefix(platform, "linux/")
	raw, config, err := jsonBlob(types.OCIConfigJSON, v1.ConfigFile{
		OS: "linux", Architecture: arch, Config: cfg,
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{h}},
	})
	if err != nil {
		return imageMetadata{}, err
	}
	manifest, desc, err := jsonBlob(types.OCIManifestSchema1, v1.Manifest{
		SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: config, Layers: []v1.Descriptor{layer},
	})
	if err != nil {
		return imageMetadata{}, err
	}
	desc.Platform = &v1.Platform{OS: "linux", Architecture: arch}
	return imageMetadata{raw, manifest, config, desc}, nil
}

// WriteTo emits a single-layer OCI layout tar, also readable as a Docker
// archive. It contains the image only, never a container's writable layer.
func (i *Image) WriteTo(w io.Writer) (int64, error) {
	return i.writeTo(context.Background(), w)
}

func (i *Image) writeTo(ctx context.Context, w io.Writer) (int64, error) {
	h, n, err := v1.SHA256(layerReader{ctx, i.RootFS()})
	if err != nil {
		return 0, err
	}
	meta, err := singleLayer(i.platform, i.config, h, n)
	if err != nil {
		return 0, err
	}
	desc := meta.desc
	index := v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Annotations: map[string]string{sourceDigest: i.digest},
	}
	docker := tarball.Descriptor{Config: blobPath(meta.config.Digest), Layers: []string{blobPath(h)}}
	for _, ref := range i.refs {
		tag, err := name.NewTag(ref)
		if err != nil {
			return 0, err
		}
		desc.Annotations = map[string]string{imageName: ref, "org.opencontainers.image.ref.name": tag.TagStr()}
		index.Manifests = append(index.Manifests, desc)
		if repo, ok := strings.CutPrefix(ref, name.DefaultRegistry+"/"); ok {
			ref = strings.TrimPrefix(repo, "library/")
		}
		docker.RepoTags = append(docker.RepoTags, ref)
	}
	if len(index.Manifests) == 0 {
		index.Manifests = []v1.Descriptor{desc}
	}
	idx, err := json.Marshal(index)
	if err != nil {
		return 0, err
	}
	compat, err := json.Marshal(tarball.Manifest{docker})
	if err != nil {
		return 0, err
	}
	out := &countingWriter{Writer: w}
	tw := tar.NewWriter(out)
	header := func(path string, size int64) error {
		return tw.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: size})
	}
	for _, f := range []struct {
		name string
		body []byte
	}{
		{"index.json", idx},
		{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{"manifest.json", compat},
		{blobPath(desc.Digest), meta.manifest},
		{blobPath(meta.config.Digest), meta.raw},
	} {
		if err := header(f.name, int64(len(f.body))); err != nil {
			return out.n, err
		}
		if _, err := tw.Write(f.body); err != nil {
			return out.n, err
		}
	}
	if err := header(blobPath(h), n); err != nil {
		return out.n, err
	}
	if _, err := io.Copy(tw, layerReader{ctx, i.RootFS()}); err != nil {
		return out.n, err
	}
	err = tw.Close()
	return out.n, err
}

// Read opens a saved image without a registry, conversion or cache.
// Files and bytes.Reader are borrowed. Keep them available while using the
// image. A non-seekable input is buffered in memory.
func Read(src io.Reader) (*Image, error) {
	return ReadPlatform(src, "")
}

// ReadPlatform opens a saved image, checking its platform when specified.
func ReadPlatform(src io.Reader, platform string) (*Image, error) {
	section := inputSection(src)
	if section == nil {
		b, err := io.ReadAll(src)
		if err != nil {
			return nil, err
		}
		section = io.NewSectionReader(bytes.NewReader(b), 0, int64(len(b)))
	}
	ctx := context.Background()
	files, err := indexArchive(ctx, section)
	if err != nil {
		return nil, err
	}
	entry, err := files.selectImage(section, platform)
	if err != nil {
		return nil, err
	}
	root, err := files.savedRoot(ctx, entry)
	if err != nil {
		return nil, err
	}
	config, err := parseConfig(entry.config)
	if err != nil {
		return nil, err
	}
	return &Image{digest: entry.original.String(), refs: entry.RepoTags, root: root, config: config.Config, platform: entry.platform}, nil
}

func inputSection(src io.Reader) *io.SectionReader {
	r, ok := src.(interface {
		io.ReadSeeker
		io.ReaderAt
	})
	if !ok {
		return nil
	}
	start, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil
	}
	end, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return nil
	}
	return io.NewSectionReader(r, start, end-start)
}

// Read and import share the same descriptor checks. Preserve the exact
// merged tar used as the base of existing containers' writable disks.
func (files archiveFiles) savedRoot(ctx context.Context, e *archiveEntry) (*io.SectionReader, error) {
	if e.original.Hex == "" {
		return nil, errors.New("expected a podkit save archive, use import for other archives")
	}
	layers := e.manifest.Layers
	if len(layers) != 1 || layers[0].MediaType != types.OCIUncompressedLayer || len(e.diffIDs) != 1 || e.diffIDs[0] != layers[0].Digest {
		return nil, errors.New("expected a single merged image layer")
	}
	root, err := files.open(e.Layers[0])
	if err != nil {
		return nil, err
	}
	if err := verifyMember(layerReader{ctx, root}, layers[0]); err != nil {
		return nil, err
	}
	return io.NewSectionReader(root, 0, root.Size()), nil
}
