package oci

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Config returns a copy so a derived image cannot modify its base.
func (i *Image) Config() v1.Config { return *i.config.DeepCopy() }

func imageTags(refs []string) ([]name.Reference, []string, error) {
	tags := make([]name.Reference, len(refs))
	names := make([]string, len(refs))
	for j, ref := range refs {
		tag, err := name.NewTag(ref)
		if err != nil {
			return nil, nil, err
		}
		tags[j], names[j] = tag, tag.Name()
	}
	return tags, names, nil
}

// TagImage reopens a local image produced by Publish and applies the requested tags.
func TagImage(ctx context.Context, home storage.Home, digest, platform string, refs []string) (*Image, error) {
	home, err := home.Managed()
	if err != nil {
		return nil, err
	}
	platform, err = requestedPlatform(platform)
	if err != nil {
		return nil, err
	}
	h, err := v1.NewHash(digest)
	if err != nil {
		return nil, err
	}
	tags, names, err := imageTags(refs)
	if err != nil {
		return nil, err
	}
	return publishLocal(ctx, home.Path("oci"), "", h, platform, tags, names)
}

// Publish stores an uncompressed root filesystem tar and its execution
// settings as a local OCI image. Tags are updated only after staging.
func Publish(ctx context.Context, home storage.Home, platform string, refs []string, config v1.Config, root io.Reader) (*Image, error) {
	home, err := home.Managed()
	if err != nil {
		return nil, err
	}
	platform, err = podkit.ResolvePlatform(platform)
	if err != nil {
		return nil, err
	}
	tags, names, err := imageTags(refs)
	if err != nil {
		return nil, err
	}
	dir := home.Path("oci")
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0755); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(tmp, "build-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	file, err := os.Create(filepath.Join(stage, "rootfs.tar"))
	if err != nil {
		return nil, err
	}
	h, size, err := v1.SHA256(io.TeeReader(layerReader{ctx, root}, file))
	if err = errors.Join(err, file.Close()); err != nil {
		return nil, err
	}
	meta, err := singleLayer(platform, config, h, size)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(stage, "config.json"), meta.raw, 0644); err != nil {
		return nil, err
	}
	return publishLocal(ctx, dir, stage, meta.desc.Digest, platform, tags, names)
}

// Open before moving any tags. Reconstruct the manifest from the stored
// layer digest and actual archive length without reading the entire tar.
func publishLocal(ctx context.Context, dir, stage string, digest v1.Hash, platform string, tags []name.Reference, names []string) (*Image, error) {
	var opened *Image
	_, err := commitImage(ctx, dir, stage, digest, tags, platform, false, func(img *image) error {
		if len(img.diffIDs) != 1 {
			return errors.New("expected a single-layer published image")
		}
		var err error
		opened, err = openImage(img, names)
		if err != nil {
			return err
		}
		meta, err := singleLayer(img.platform, img.config, img.diffIDs[0], opened.root.Size())
		if err != nil {
			return err
		}
		if meta.desc.Digest != digest {
			return errors.New("cached image does not match its manifest")
		}
		return nil
	})
	if err != nil {
		if opened != nil {
			opened.Close()
		}
		return nil, err
	}
	return opened, nil
}
