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
	tags := make([]name.Reference, len(refs))
	names := make([]string, len(refs))
	for j, ref := range refs {
		tag, err := name.NewTag(ref)
		if err != nil {
			return nil, err
		}
		tags[j], names[j] = tag, tag.Name()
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
	img, err := commitImage(ctx, dir, stage, meta.desc.Digest, tags, platform, false)
	if err != nil {
		return nil, err
	}
	return openImage(img, names)
}
