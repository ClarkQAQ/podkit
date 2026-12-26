package oci

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Index tar members by offset so layers can be read in manifest order without
// unpacking paths to the host or keeping layer data in memory.
type archiveFiles map[string]*io.SectionReader

func indexArchive(ctx context.Context, f *io.SectionReader) (archiveFiles, error) {
	files := make(archiveFiles)
	f = io.NewSectionReader(f, 0, f.Size())
	tr := tar.NewReader(f)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			off, err := f.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, err
			}
			files[path.Clean(h.Name)] = io.NewSectionReader(f, off, h.Size)
		}
	}
}

func (files archiveFiles) open(file string) (*io.SectionReader, error) {
	r := files[path.Clean(file)]
	if r == nil {
		return nil, fmt.Errorf("missing archive member %q", file)
	}
	return io.NewSectionReader(r, 0, r.Size()), nil
}

// Docker archives reference paths. OCI layouts also supply content digests.
type archiveEntry struct {
	tarball.Descriptor
	digest   v1.Hash
	original v1.Hash
	config   []byte
	diffIDs  []v1.Hash
	manifest v1.Manifest
}

func (files archiveFiles) read(file string, d v1.Descriptor) ([]byte, error) {
	r, err := files.open(file)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(r)
	if err == nil && d.Digest.Hex != "" {
		err = verifyMember(bytes.NewReader(raw), d)
	}
	return raw, err
}

func verifyMember(r io.Reader, d v1.Descriptor) error {
	hash, err := v1.Hasher(d.Digest.Algorithm)
	if err != nil {
		return err
	}
	n, err := io.Copy(hash, r)
	if err != nil {
		return err
	}
	if n != d.Size || fmt.Sprintf("%x", hash.Sum(nil)) != d.Digest.Hex {
		return fmt.Errorf("archive blob does not match %s", d.Digest)
	}
	return nil
}

func (files archiveFiles) ociEntries(index v1.IndexManifest, tag string) ([]archiveEntry, error) {
	var entries []archiveEntry
	for _, d := range index.Manifests {
		if d.Platform != nil && (d.Platform.OS != "linux" || d.Platform.Architecture != "arm64") {
			continue
		}
		if !d.MediaType.IsIndex() && !d.MediaType.IsImage() {
			continue
		}
		raw, err := files.read(blobPath(d.Digest), d)
		if err != nil {
			return nil, err
		}
		ref := cmp.Or(d.Annotations[imageName], d.Annotations["org.opencontainers.image.ref.name"], tag)
		if d.MediaType.IsIndex() {
			var child v1.IndexManifest
			if err := json.Unmarshal(raw, &child); err != nil {
				return nil, err
			}
			children, err := files.ociEntries(child, ref)
			if err != nil {
				return nil, err
			}
			entries = append(entries, children...)
			continue
		}
		e := archiveEntry{digest: d.Digest}
		if err := json.Unmarshal(raw, &e.manifest); err != nil {
			return nil, err
		}
		if ref != "" {
			e.RepoTags = []string{ref}
		}
		e.Config = blobPath(e.manifest.Config.Digest)
		for _, layer := range e.manifest.Layers {
			e.Layers = append(e.Layers, blobPath(layer.Digest))
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func (files archiveFiles) selectImage(f *io.SectionReader) (*archiveEntry, error) {
	var entries []archiveEntry
	var original v1.Hash
	switch {
	case files["oci-layout"] != nil || (files["index.json"] != nil && files["manifest.json"] == nil):
		r, err := files.open("index.json")
		if err != nil {
			return nil, err
		}
		index, err := v1.ParseIndexManifest(r)
		if err != nil {
			return nil, err
		}
		// Older archives store the pinned platform digest under a previous project name.
		if src := cmp.Or(index.Annotations[sourceDigest],
			index.Annotations["io.linlet.source.digest"],
			index.Annotations["io.unkernel.source.digest"]); src != "" {
			original, err = v1.NewHash(src)
			if err != nil {
				return nil, err
			}
		}
		entries, err = files.ociEntries(*index, "")
		if err != nil {
			return nil, err
		}
	case files["manifest.json"] != nil:
		if err := json.NewDecoder(files["manifest.json"]).Decode(&entries); err != nil {
			return nil, err
		}
	default:
		if f.Size() == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		// Plain filesystem tar: the entire input is the only layer.
		files["."] = f
		return &archiveEntry{Descriptor: tarball.Descriptor{Layers: []string{"."}}}, nil
	}

	var selected *archiveEntry
	for i := range entries {
		e := &entries[i]
		raw, err := files.read(e.Config, e.manifest.Config)
		if err != nil {
			return nil, err
		}
		var c v1.ConfigFile
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		if c.OS != "linux" || c.Architecture != "arm64" {
			continue
		}
		if selected == nil {
			e.config, e.diffIDs = raw, c.RootFS.DiffIDs
			selected = e
		} else if selected.digest == e.digest && selected.Config == e.Config && slices.Equal(selected.Layers, e.Layers) {
			selected.RepoTags = append(selected.RepoTags, e.RepoTags...)
		} else {
			return nil, errors.New("archive contains multiple linux/arm64 images")
		}
	}
	if selected == nil {
		return nil, errors.New("archive contains no linux/arm64 image")
	}
	selected.original = original
	return selected, nil
}

type archiveLayer struct {
	ctx     context.Context
	content *io.SectionReader
	desc    v1.Descriptor
}

func (l archiveLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(layerReader{l.ctx, io.NewSectionReader(l.content, 0, l.content.Size())}), nil
}

func (l archiveLayer) Digest() (v1.Hash, error)            { return l.desc.Digest, nil }
func (l archiveLayer) Size() (int64, error)                { return l.desc.Size, nil }
func (l archiveLayer) MediaType() (types.MediaType, error) { return l.desc.MediaType, nil }

func (files archiveFiles) layer(ctx context.Context, file string, d *v1.Descriptor) (v1.Layer, error) {
	r, err := files.open(file)
	if err != nil {
		return nil, err
	}
	if d.Digest.Hex != "" {
		err = verifyMember(layerReader{ctx, r}, *d)
	} else {
		var header [4]byte
		if _, err := r.ReadAt(header[:], 0); err != nil {
			return nil, fmt.Errorf("layer %s: %w", file, err)
		}
		switch {
		case header[0] == 0x1f && header[1] == 0x8b:
			d.MediaType = types.OCILayer
		case header == [4]byte{0x28, 0xb5, 0x2f, 0xfd}:
			d.MediaType = types.OCILayerZStd
		default:
			d.MediaType = types.OCIUncompressedLayer
		}
		d.Digest, d.Size, err = v1.SHA256(layerReader{ctx, r})
	}
	if err != nil {
		return nil, err
	}
	return partial.CompressedToLayer(archiveLayer{ctx, r, *d})
}

func (files archiveFiles) source(ctx context.Context, e *archiveEntry) (archiveSource, error) {
	src := archiveSource{config: e.config}
	if e.original.Hex != "" {
		root, err := files.savedRoot(ctx, e)
		src.merged, e.digest = root, e.original
		return src, err
	}
	if e.diffIDs != nil && len(e.diffIDs) != len(e.Layers) {
		return src, errors.New("layer count does not match image configuration")
	}
	if e.digest.Hex == "" {
		e.manifest = v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Layers: make([]v1.Descriptor, len(e.Layers))}
	}
	for i, file := range e.Layers {
		d := &e.manifest.Layers[i]
		layer, err := files.layer(ctx, file, d)
		if err != nil {
			return src, err
		}
		// Docker archives identify layers by their uncompressed digest.
		if e.digest.Hex == "" && e.diffIDs != nil && d.Digest != e.diffIDs[i] {
			id, err := layer.DiffID()
			if err != nil {
				return src, err
			}
			if id != e.diffIDs[i] {
				return src, fmt.Errorf("layer %s does not match %s", file, e.diffIDs[i])
			}
		}
		src.layers = append(src.layers, layer)
	}
	if e.digest.Hex != "" {
		return src, nil
	}

	// Synthesize a platform manifest for Docker save and plain tar inputs.
	var err error
	if e.Config == "" {
		src.config, e.manifest.Config, err = jsonBlob(types.OCIConfigJSON, v1.ConfigFile{
			OS: "linux", Architecture: "arm64",
			Config: v1.Config{Cmd: []string{"/bin/sh"}},
			RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{e.manifest.Layers[0].Digest}},
		})
	} else {
		e.manifest.Config.MediaType = types.OCIConfigJSON
		e.manifest.Config.Digest, e.manifest.Config.Size, err = v1.SHA256(bytes.NewReader(src.config))
	}
	if err != nil {
		return src, err
	}
	_, desc, err := jsonBlob(types.OCIManifestSchema1, e.manifest)
	e.digest = desc.Digest
	return src, err
}
