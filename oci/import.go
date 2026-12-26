package oci

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Load imports an archive under its original tags.
func Load(ctx context.Context, src io.Reader, opts Options) (*Image, error) {
	return Import(ctx, src, "", opts)
}

// Import caches a saved image, Docker save archive, OCI layout tar or
// Linux root tar. A nonempty tag replaces the archive's tags.
func Import(ctx context.Context, src io.Reader, tag string, opts Options) (*Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	home, err := opts.Home.Managed()
	if err != nil {
		return nil, err
	}
	dir := home.Path("oci")
	section := inputSection(src)
	if section != nil {
		src = section
	}
	// Seek directly in plain tar files. Only streams and gzip inputs need
	// a temporary file to read their layers in manifest order.
	in := bufio.NewReader(layerReader{ctx, src})
	magic, err := in.Peek(2)
	if err != nil {
		return nil, err
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(in)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		src, section = gz, nil
	} else {
		src = in
	}
	if section == nil {
		tmp := filepath.Join(dir, "tmp")
		if err := os.MkdirAll(tmp, 0755); err != nil {
			return nil, err
		}
		file, err := os.CreateTemp(tmp, "import-*.tar")
		if err != nil {
			return nil, err
		}
		defer os.Remove(file.Name())
		defer file.Close()
		n, err := io.Copy(file, layerReader{ctx, src})
		if err != nil {
			return nil, err
		}
		section = io.NewSectionReader(file, 0, n)
	}
	img, refs, err := importArchive(ctx, dir, section, tag, opts)
	if err != nil {
		return nil, err
	}
	return openImage(img, refs)
}

func importArchive(ctx context.Context, dir string, f *io.SectionReader, tag string, opts Options) (*image, []string, error) {
	files, err := indexArchive(ctx, f)
	if err != nil {
		return nil, nil, err
	}
	e, err := files.selectImage(f, opts.Platform)
	if err != nil {
		return nil, nil, err
	}
	src, err := files.source(ctx, e)
	if err != nil {
		return nil, nil, err
	}
	refs, err := importTags(tag, e.RepoTags, e.digest)
	if err != nil {
		return nil, nil, err
	}
	img, err := cacheImage(ctx, dir, e.digest, refs, e.platform, e.multi, opts.Progress, func() (archiveSource, error) { return src, nil })
	if err != nil {
		return nil, nil, err
	}
	return img, referenceNames(refs), nil
}

func importTags(tag string, originals []string, digest v1.Hash) ([]name.Reference, error) {
	if tag != "" {
		originals = []string{tag}
	} else if len(originals) == 0 {
		originals = []string{"local/import:" + digest.Hex[:12]}
	}
	seen := make(map[string]bool)
	var refs []name.Reference
	for _, original := range originals {
		ref, err := name.NewTag(original)
		if err != nil {
			return nil, err
		}
		if !seen[ref.Name()] {
			refs = append(refs, ref)
			seen[ref.Name()] = true
		}
	}
	return refs, nil
}

func referenceNames(refs []name.Reference) []string {
	names := make([]string, len(refs))
	for i, ref := range refs {
		names[i] = ref.Name()
	}
	return names
}
