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
	"sync/atomic"

	"github.com/ClarkQAQ/podkit"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func refPath(dir string, ref name.Reference) string {
	return canonicalRefPath(dir, ref.Name())
}

func canonicalRefPath(dir, reference string) string {
	return filepath.Join(dir, "refs", fmt.Sprintf("%x", sha256.Sum256([]byte(reference))))
}

// ARM64 keeps the original key so an existing cache works offline.
func platformRefPath(dir, reference, platform string) string {
	if platform != podkit.LinuxARM64 {
		reference = platform + "\x00" + reference
	}
	return canonicalRefPath(dir, reference)
}

func readRef(path string) (digest, reference string, multi bool, err error) {
	// These records are just a digest and a name. Avoid an extra stat
	// per file when collecting the aliases for an image.
	f, err := os.Open(path)
	if err != nil {
		return "", "", false, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return "", "", false, err
	}
	digest, rest, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	reference, kind, _ := strings.Cut(rest, "\n")
	return digest, reference, kind == "index", nil
}

func cachedRef(dir string, ref name.Reference, request string) (*image, error) {
	if _, ok := ref.(name.Digest); ok {
		img, err := cachedImage(dir, ref.Identifier())
		if err == nil {
			if err := matchPlatform(request, img.platform); err != nil {
				return nil, err
			}
			return img, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	for i, platform := range lookupPlatforms(request) {
		digest, reference, multi, err := readRef(platformRefPath(dir, ref.Name(), platform))
		if errors.Is(err, os.ErrNotExist) || multi && i != 0 {
			continue
		}
		if err != nil {
			return nil, err
		}
		img, err := cachedImage(dir, digest)
		if err != nil {
			return nil, err
		}
		if err := matchPlatform(platform, img.platform); err != nil {
			return nil, err
		}
		if reference == "" {
			// Upgrade old digest-only refs without undoing a concurrent retag.
			_ = withStoreLock(dir, func() error {
				return rememberRef(dir, ref, digest)
			})
		}
		return img, nil
	}
	return nil, os.ErrNotExist
}

func rememberRef(dir string, ref name.Reference, digest string) error {
	d, r, _, err := readRef(refPath(dir, ref))
	if err != nil || d != digest || r != "" {
		return err
	}
	return recordRef(dir, ref, digest, podkit.LinuxARM64, false)
}

func recordRef(dir string, ref name.Reference, digest, platform string, multi bool) error {
	path := platformRefPath(dir, ref.Name(), platform)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".ref-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	record := digest + "\n" + ref.Name() + "\n"
	if multi {
		// A partial cache of a multi-platform tag or index must never
		// silently choose a different guest on a host-platform miss.
		record += "index\n"
	}
	_, err = f.WriteString(record)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func parseConfig(raw []byte) (v1.ConfigFile, error) {
	var c v1.ConfigFile
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	_, err := podkit.ResolvePlatform(configPlatform(c))
	return c, err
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
	st, err := os.Stat(rootfs)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid image archive %s", rootfs)
	}
	return &image{digest: digest, rootfs: rootfs, config: config.Config, platform: configPlatform(config), diffIDs: config.RootFS.DiffIDs}, nil
}

type archiveSource struct {
	config []byte
	layers []v1.Layer
	merged io.Reader
}

func stageImage(ctx context.Context, stage string, src archiveSource, platform string, report func(Progress)) error {
	c, err := parseConfig(src.config)
	if err != nil {
		return err
	}
	if err := matchPlatform(platform, configPlatform(c)); err != nil {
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

func cacheImage(ctx context.Context, dir string, digest v1.Hash, refs []name.Reference, platform string, multi bool, report func(Progress), load func() (archiveSource, error)) (*image, error) {
	lease, err := imageLease(ctx, dir, digest)
	if err != nil {
		return nil, err
	}
	var stage string
	if lease != nil {
		defer lease.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
		if notify := report; notify != nil {
			var calls atomic.Uint64
			pullCallbacks.Store(lease, &calls)
			defer pullCallbacks.Delete(lease)
			report = func(p Progress) {
				calls.Add(1)
				notify(p)
				calls.Add(1)
			}
		}
		if err := stageImage(ctx, stage, src, platform, report); err != nil {
			return nil, err
		}
	}
	return commitImage(ctx, dir, stage, digest, refs, platform, multi, nil)
}

// Only the local publication step competes with image removal.
func commitImage(ctx context.Context, dir, stage string, digest v1.Hash, refs []name.Reference, platform string, multi bool, prepare func(*image) error) (*image, error) {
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
		if err := matchPlatform(platform, img.platform); err != nil {
			return err
		}
		if prepare != nil {
			if err := prepare(img); err != nil {
				return err
			}
		}
		for _, ref := range refs {
			if err := recordRef(dir, ref, img.digest, img.platform, multi); err != nil {
				return err
			}
		}
		return nil
	})
	return img, err
}
