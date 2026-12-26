package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

type image struct {
	digest string
	rootfs string
	config v1.Config
}

func resolve(ctx context.Context, dir string, ref name.Reference, opts Options) (*image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if opts.Pull != PullAlways {
		cached, err := cachedRef(dir, ref)
		if !errors.Is(err, os.ErrNotExist) {
			return cached, err
		}
		if opts.Pull == PullNever {
			return nil, fmt.Errorf("oci: %s is not cached: %w", ref, os.ErrNotExist)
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
	desc, err := remote.Get(ref, remote.WithContext(ctx), remote.WithPlatform(v1.Platform{OS: "linux", Architecture: "arm64"}))
	if err != nil {
		return nil, fmt.Errorf("oci: pull %s: %w", ref, err)
	}
	src, err := desc.Image()
	if err != nil {
		var index v1.IndexManifest
		if desc.MediaType.IsIndex() && json.Unmarshal(desc.Manifest, &index) == nil {
			var platforms []string
			for _, m := range index.Manifests {
				if m.Platform != nil {
					platforms = append(platforms, m.Platform.String())
				}
			}
			err = fmt.Errorf("%w (available platforms: %v)", err, platforms)
		}
		return nil, fmt.Errorf("oci: resolve %s for linux/arm64: %w", ref, err)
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
	img, err := cacheImage(ctx, dir, digest, refs, report, func() (archiveSource, error) {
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
