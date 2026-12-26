package oci

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/storage"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Image is a reusable, read-only Linux image. Close releases any
// cache file held by Pull or Import. Read borrows its input instead.
type Image struct {
	platform string
	digest   string
	refs     []string
	config   v1.Config
	root     *io.SectionReader
	file     *os.File
}

func (i *Image) Platform() string                         { return i.platform }
func (i *Image) Digest() string                           { return i.digest }
func (i *Image) References() []string                     { return slices.Clone(i.refs) }
func (i *Image) RootFS() io.Reader                        { return io.NewSectionReader(i.root, 0, i.root.Size()) }
func (i *Image) Entrypoint(args ...string) podkit.Command { return command(i.config, args) }

func (i *Image) Close() error {
	if i.file == nil {
		return nil
	}
	return i.file.Close()
}

func openImage(img *image, refs []string) (*Image, error) {
	file, err := os.Open(img.rootfs)
	if err != nil {
		return nil, err
	}
	st, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &Image{
		digest: img.digest, platform: img.platform, refs: refs, config: img.config,
		file: file, root: io.NewSectionReader(file, 0, st.Size()),
	}, nil
}

// Recognize the same local IDs as images and rmi, including untagged images.
func resolveName(home storage.Home, ref string) (name.Reference, []string, error) {
	id := strings.TrimPrefix(ref, "sha256:")
	if id != "" && strings.Trim(id, "0123456789abcdef") == "" {
		info, err := InspectImage(home, ref)
		if err == nil {
			repo := "local/import"
			if len(info.References) > 0 {
				tag, err := name.NewTag(info.References[0])
				if err != nil {
					return nil, nil, err
				}
				repo = tag.Context().Name()
			}
			d, err := name.NewDigest(repo + "@" + info.Digest)
			return d, info.References, err
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, nil, err
	}
	if _, ok := r.(name.Tag); ok {
		return r, []string{r.Name()}, nil
	}
	return r, nil, nil
}

// Pull resolves an image without starting a VM or creating a container.
// It follows the same Home, Pull policy and Progress settings as Open.
func Pull(ctx context.Context, ref string, opts Options) (*Image, error) {
	if err := opts.Pull.Validate(); err != nil {
		return nil, err
	}
	home, err := opts.Home.Managed()
	if err != nil {
		return nil, err
	}
	r, refs, err := resolveName(home, ref)
	if err != nil {
		return nil, err
	}
	img, err := resolve(ctx, home.Path("oci"), r, opts)
	if err != nil {
		return nil, err
	}
	return openImage(img, refs)
}

// Save writes a portable single-layer image. A cache miss follows opts.Pull.
func Save(ctx context.Context, ref string, dst io.Writer, opts Options) error {
	img, err := Pull(ctx, ref, opts)
	if err != nil {
		return err
	}
	defer img.Close()
	_, err = img.writeTo(ctx, dst)
	return err
}
