package oci

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func refPath(dir string, ref name.Reference) string {
	return canonicalRefPath(dir, ref.Name())
}

func canonicalRefPath(dir, reference string) string {
	return filepath.Join(dir, "refs", fmt.Sprintf("%x", sha256.Sum256([]byte(reference))))
}

func readRef(path string) (digest, reference string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	digest, reference, _ = strings.Cut(strings.TrimSpace(string(b)), "\n")
	return digest, reference, nil
}

func cachedRef(dir string, ref name.Reference) (*image, error) {
	if _, ok := ref.(name.Digest); ok {
		img, err := cachedImage(dir, ref.Identifier())
		if !errors.Is(err, os.ErrNotExist) {
			return img, err
		}
	}
	path := refPath(dir, ref)
	digest, reference, err := readRef(path)
	if err != nil {
		return nil, err
	}
	img, err := cachedImage(dir, digest)
	if err == nil && reference == "" {
		// Older refs stored only the digest. Upgrade on a known lookup,
		// without requiring write access or undoing a concurrent retag.
		_ = withStoreLock(dir, func() error {
			return rememberRef(dir, ref, digest)
		})
	}
	return img, err
}

func rememberRef(dir string, ref name.Reference, digest string) error {
	d, r, err := readRef(refPath(dir, ref))
	if err != nil || d != digest || r != "" {
		return err
	}
	return recordRef(dir, ref, digest)
}

func recordRef(dir string, ref name.Reference, digest string) error {
	path := refPath(dir, ref)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".ref-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(digest + "\n" + ref.Name() + "\n")
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func parseConfig(raw []byte) (v1.Config, error) {
	var c v1.ConfigFile
	if err := json.Unmarshal(raw, &c); err != nil {
		return v1.Config{}, err
	}
	if c.OS != "linux" || c.Architecture != "arm64" {
		return v1.Config{}, fmt.Errorf("expected linux/arm64 image, got %s/%s", c.OS, c.Architecture)
	}
	return c.Config, nil
}

func cachedImage(dir, digest string) (*image, error) {
	h, err := v1.NewHash(digest)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "images", h.Hex)
	raw, err := os.ReadFile(filepath.Join(path, "config.json"))
	if err != nil {
		return nil, err
	}
	config, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	rootfs := filepath.Join(path, "rootfs.tar")
	if _, err := os.Stat(rootfs); err != nil {
		return nil, err
	}
	return &image{digest: digest, rootfs: rootfs, config: config}, nil
}

type archiveSource struct {
	config []byte
	layers []v1.Layer
	merged io.Reader
}

func stageImage(ctx context.Context, stage string, src archiveSource, report func(Progress)) error {
	if _, err := parseConfig(src.config); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "config.json"), src.config, 0o644); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(stage, "rootfs.tar"))
	if err != nil {
		return err
	}
	if src.merged != nil {
		_, err = io.Copy(f, layerReader{ctx, src.merged})
	} else {
		err = mergeLayers(ctx, src.layers, stage, f, report)
	}
	return errors.Join(err, f.Close())
}

func publishImage(dir, stage string, digest v1.Hash) error {
	path := filepath.Join(dir, "images", digest.Hex)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.Rename(stage, path); err != nil {
		// A concurrent pull may have already published this digest. Repair
		// missing files without disturbing any readers of the existing ones.
		if _, statErr := os.Stat(path); statErr != nil {
			return err
		}
		for _, file := range []string{"config.json", "rootfs.tar"} {
			dst := filepath.Join(path, file)
			if _, statErr := os.Stat(dst); errors.Is(statErr, os.ErrNotExist) {
				if err := os.Rename(filepath.Join(stage, file), dst); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func cacheImage(ctx context.Context, dir string, digest v1.Hash, refs []name.Reference, report func(Progress), load func() (archiveSource, error)) (*image, error) {
	var stage string
	if _, err := cachedImage(dir, digest.String()); errors.Is(err, os.ErrNotExist) {
		tmp := filepath.Join(dir, "tmp")
		if err := os.MkdirAll(tmp, 0755); err != nil {
			return nil, err
		}
		stage, err = os.MkdirTemp(tmp, "image-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(stage)
		src, err := load()
		if err != nil {
			return nil, err
		}
		if err := stageImage(ctx, stage, src, report); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	// Only the local publication step competes with image removal.
	var img *image
	err := withStoreLock(dir, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if stage != "" {
			if err := publishImage(dir, stage, digest); err != nil {
				return err
			}
		}
		var err error
		img, err = cachedImage(dir, digest.String())
		if err != nil {
			return err
		}
		for _, ref := range refs {
			if err := recordRef(dir, ref, img.digest); err != nil {
				return err
			}
		}
		return nil
	})
	return img, err
}
