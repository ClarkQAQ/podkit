package oci

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/ClarkQAQ/podkit"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

type image struct {
	platform string
	digest   string
	rootfs   string
	config   v1.Config
	diffIDs  []v1.Hash
}

func resolve(ctx context.Context, dir string, ref name.Reference, opts Options) (*image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request, err := requestedPlatform(opts.Platform)
	if err != nil {
		return nil, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if opts.Pull != PullAlways {
		cached, err := cachedRef(dir, ref, request)
		if !errors.Is(err, os.ErrNotExist) {
			return cached, err
		}
		if opts.Pull == PullNever {
			return nil, fmt.Errorf("oci: %s is not cached for %s: %w", ref, cmp.Or(request, podkit.HostPlatform()), os.ErrNotExist)
		}
	}

	var report func(Progress)
	if opts.Progress != nil {
		report = func(p Progress) {
			p.Reference = ref.String()
			opts.Progress(p)
		}
		report(Progress{Stage: Pulling})
	}
	want := cmp.Or(request, podkit.HostPlatform())
	desc, err := remote.Get(ref, remote.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("oci: pull %s: %w", ref, err)
	}
	src, platform, multi, err := registryImage(desc, request)
	if err != nil {
		return nil, fmt.Errorf("oci: resolve %s for %s: %w", ref, want, err)
	}
	digest, err := src.Digest()
	if err != nil {
		return nil, err
	}
	// A tag can identify an index. Its digest and the selected manifest
	// digest must both work offline, even after the tag moves.
	var refs []name.Reference
	if desc.Digest != digest && ref.Identifier() != desc.Digest.String() {
		refs = append(refs, ref.Context().Digest(desc.Digest.String()))
	}
	if ref.Identifier() != digest.String() {
		refs = append(refs, ref)
	}
	img, err := cacheImage(ctx, dir, digest, refs, platform, multi, report, func() (archiveSource, error) {
		raw, err := src.RawConfigFile()
		if err != nil {
			return archiveSource{}, err
		}
		layers, err := src.Layers()
		return archiveSource{config: raw, layers: layers}, err
	})
	if err != nil {
		return nil, fmt.Errorf("oci: %s: %w", ref, err)
	}
	if report != nil {
		report(Progress{Stage: PullComplete, Digest: img.digest})
	}
	return img, nil
}

// A manifest carries its own platform. An index can contain nested indexes
// or omit platforms, so resolve its descriptors before choosing a variant.
func registryImage(desc *remote.Descriptor, request string) (v1.Image, string, bool, error) {
	if !desc.MediaType.IsIndex() {
		img, err := desc.Image()
		return img, request, false, err
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, "", false, err
	}
	variants := make(map[string]func() (v1.Image, error))
	if err := registryVariants(idx, variants); err != nil {
		return nil, "", false, err
	}
	p := selectPlatform(request, variants)
	load := variants[p]
	if load == nil {
		return nil, "", false, fmt.Errorf("no %s image (available platforms: %v)", p, slices.Sorted(maps.Keys(variants)))
	}
	img, err := load()
	return img, p, len(variants) > 1, err
}

func registryVariants(idx v1.ImageIndex, variants map[string]func() (v1.Image, error)) error {
	manifest, err := idx.IndexManifest()
	if err != nil {
		return err
	}
	for _, d := range manifest.Manifests {
		if d.MediaType.IsIndex() {
			child, err := idx.ImageIndex(d.Digest)
			if err != nil {
				return err
			}
			if err := registryVariants(child, variants); err != nil {
				return err
			}
			continue
		}
		if !d.MediaType.IsImage() {
			continue
		}
		load := func() (v1.Image, error) { return idx.Image(d.Digest) }
		var p string
		if d.Platform != nil {
			p = d.Platform.OS + "/" + d.Platform.Architecture
		} else {
			// The registry library assumes linux/amd64 for missing metadata.
			// Read the config instead, without fetching any layers.
			img, err := load()
			if err != nil {
				return err
			}
			c, err := img.ConfigFile()
			if err != nil {
				return err
			}
			p = configPlatform(*c)
			load = func() (v1.Image, error) { return img, nil }
		}
		if _, err := podkit.ResolvePlatform(p); err == nil && variants[p] == nil {
			variants[p] = load
		}
	}
	return nil
}
