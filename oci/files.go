package oci

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/ClarkQAQ/podkit"
	"github.com/google/go-containerregistry/pkg/name"
)

// OpenFiles reads a cached image or existing named container without
// pulling, creating a binding, mounting devices or starting a VM.
func OpenFiles(ctx context.Context, ref string, opts Options, cfg podkit.Config) (*podkit.FileView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.RootFS != nil || cfg.Image != nil || cfg.DataDir != "" {
		return nil, errors.New("OCI file view conflicts with root filesystem configuration")
	}
	home, err := opts.Home.Managed()
	if err != nil {
		return nil, err
	}
	opts.Platform, err = requestedPlatform(opts.Platform, cfg.Platform)
	if err != nil {
		return nil, err
	}
	cfg.Platform = opts.Platform
	var view *podkit.FileView
	err = withStoreReadLock(home.Path("oci"), func() error {
		if opts.Name != "" {
			if err := validateName(opts.Name); err != nil {
				return err
			}
			cfg.DataDir = filepath.Join(string(home), "containers", opts.Name)
			b, pinned, err := readBinding(cfg.DataDir)
			if err != nil {
				return err
			}
			if opts.PinnedDigest != "" && opts.PinnedDigest != b.Digest {
				return errors.New("container image digest mismatch")
			}
			if ref != "" && ref != b.Reference && ref != pinned.Name() && ref != b.Digest {
				r, err := name.ParseReference(ref)
				if err != nil {
					return err
				}
				if r.Name() != b.Reference && r.Name() != pinned.Name() {
					return errors.New("container image reference mismatch")
				}
			}
			if err := matchPlatform(opts.Platform, b.Platform); err != nil {
				return err
			}
			opts.Platform = b.Platform
			opts.PinnedDigest = b.Digest
		}
		cache := home.Path("oci")
		if opts.PinnedDigest != "" {
			ref = opts.PinnedDigest
		}
		record, _, err := lookupImage(cache, ref, opts.Platform)
		if err != nil {
			return err
		}
		cached, err := cachedImage(cache, record.Digest)
		if err != nil {
			return err
		}
		img, err := openImage(cached, record.References)
		if err != nil {
			return err
		}
		defer img.Close()
		if opts.PinnedDigest != "" && img.Digest() != opts.PinnedDigest {
			return errors.New("image digest mismatch")
		}
		cfg.Image = img
		view, err = podkit.OpenFiles(ctx, cfg)
		return err
	})
	return view, err
}
