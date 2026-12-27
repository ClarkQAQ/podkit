package oci

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit/storage"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// ImageInfo describes one platform manifest in the local cache.
type ImageInfo struct {
	Platform   string    `json:"platform"`
	Digest     string    `json:"digest"`
	References []string  `json:"references"` // Canonical tags, excluding index digest aliases.
	Size       int64     `json:"size"`       // Bytes used by the merged archive and configuration.
	Created    time.Time `json:"created"`    // Local archive time.
}

type imageRecord struct {
	ImageInfo
	path    string
	aliases []string // Includes index digests and legacy refs with unknown names.
	usedBy  string
}

func readImageRecord(dir string, digest v1.Hash) (*imageRecord, error) {
	path := filepath.Join(dir, "images", digest.Hex)
	root, err := os.Stat(filepath.Join(path, "rootfs.tar"))
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(path, "config.json"))
	if err != nil {
		return nil, err
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("image %s: %w", digest, err)
	}
	return &imageRecord{path: path, ImageInfo: ImageInfo{
		Digest: digest.String(), Platform: configPlatform(cfg), References: []string{}, Size: root.Size() + int64(len(raw)), Created: root.ModTime(),
	}}, nil
}

// A short ID can match several digests. Filter directory names before
// reading any metadata, including when restricting matches to a platform.
func imageRecords(dir, prefix string) (map[string]*imageRecord, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "images"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	images := make(map[string]*imageRecord)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		algo := "sha256:"
		if len(entry.Name()) == 128 {
			algo = "sha512:"
		}
		if !strings.HasPrefix(entry.Name(), strings.TrimPrefix(prefix, algo)) {
			continue
		}
		digest, err := v1.NewHash(algo + entry.Name())
		if err != nil {
			continue
		}
		img, err := readImageRecord(dir, digest)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		images[img.Digest] = img
	}
	return images, nil
}

func imageAliases(home storage.Home, images map[string]*imageRecord, tag string, removing bool) error {
	if len(images) == 0 {
		return nil
	}
	dir := home.Path("oci")
	refs, err := os.ReadDir(filepath.Join(dir, "refs"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	legacy := make(map[string]*imageRecord)
	for _, entry := range refs {
		if !entry.Type().IsRegular() || len(entry.Name()) != 64 {
			continue
		}
		path := filepath.Join(dir, "refs", entry.Name())
		digest, reference, _, err := readRef(path)
		if err != nil {
			return err
		}
		img := images[digest]
		if img == nil {
			continue
		}
		img.aliases = append(img.aliases, path)
		if reference == "" {
			if tag == "" || path != platformRefPath(dir, tag, img.Platform) {
				legacy[path] = img
				continue
			}
			reference = tag
		}
		if !strings.Contains(reference, "@") {
			img.References = append(img.References, reference)
		}
	}
	// Only removal and digest-only legacy refs need container bindings.
	// Recover a name only when both the hashed path and pinned digest match.
	if removing || len(legacy) != 0 {
		bindings, err := listBindings(home)
		if err != nil {
			return err
		}
		for _, c := range bindings {
			img := images[c.Digest]
			if img == nil {
				continue
			}
			img.usedBy = c.Name
			path := platformRefPath(dir, c.Reference, c.Platform)
			if legacy[path] == img && !strings.Contains(c.Reference, "@") {
				img.References = append(img.References, c.Reference)
				delete(legacy, path)
			}
		}
	}
	for _, img := range images {
		slices.Sort(img.References)
	}
	return nil
}

// ListImages lists locally cached images, newest first. It never contacts a registry.
func ListImages(home storage.Home) ([]ImageInfo, error) {
	home, err := home.Managed()
	if err != nil {
		return nil, err
	}
	var result []ImageInfo
	err = withStoreReadLock(home.Path("oci"), func() error {
		images, err := imageRecords(home.Path("oci"), "")
		if err != nil {
			return err
		}
		if err := imageAliases(home, images, "", false); err != nil {
			return err
		}
		result = make([]ImageInfo, 0, len(images))
		for _, img := range images {
			result = append(result, img.ImageInfo)
		}
		return nil
	})
	slices.SortFunc(result, func(a, b ImageInfo) int {
		return cmp.Or(b.Created.Compare(a.Created), strings.Compare(a.Digest, b.Digest))
	})
	return result, err
}

func lookupImage(dir, target, request string) (*imageRecord, string, error) {
	if ref, err := name.ParseReference(target); err == nil {
		for i, p := range lookupPlatforms(request) {
			id, _, multi, err := readRef(platformRefPath(dir, ref.Name(), p))
			if errors.Is(err, os.ErrNotExist) || i != 0 && multi {
				continue
			}
			if err != nil {
				return nil, "", err
			}
			digest, err := v1.NewHash(id)
			if err != nil {
				return nil, "", err
			}
			img, err := readImageRecord(dir, digest)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, "", err
			}
			if img.Platform == p {
				if _, ok := ref.(name.Tag); ok {
					return img, ref.Name(), nil
				}
				return img, "", nil
			}
		}
		if d, ok := ref.(name.Digest); ok {
			target = d.DigestStr()
		}
	}

	missing := fmt.Errorf("image %q is not cached: %w", target, os.ErrNotExist)
	if digest, err := v1.NewHash(target); err == nil {
		img, err := readImageRecord(dir, digest)
		if errors.Is(err, os.ErrNotExist) || err == nil && request != "" && img.Platform != request {
			return nil, "", missing
		}
		return img, "", err
	}
	id := strings.TrimPrefix(strings.TrimPrefix(target, "sha256:"), "sha512:")
	if id == "" || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, "", missing
	}
	images, err := imageRecords(dir, target)
	if err != nil {
		return nil, "", err
	}
	var match *imageRecord
	for _, img := range images {
		if request != "" && img.Platform != request {
			continue
		}
		if match != nil {
			return nil, "", fmt.Errorf("ambiguous image ID %q", target)
		}
		match = img
	}
	if match == nil {
		return nil, "", missing
	}
	return match, "", nil
}

func findImage(home storage.Home, target, platform string, removing bool) (*imageRecord, string, error) {
	request, err := requestedPlatform(platform)
	if err != nil {
		return nil, "", err
	}
	img, tag, err := lookupImage(home.Path("oci"), target, request)
	if err != nil {
		return nil, "", err
	}
	err = imageAliases(home, map[string]*imageRecord{img.Digest: img}, tag, removing)
	return img, tag, err
}

// InspectImage looks up a local reference, digest, or unique ID prefix.
func InspectImage(home storage.Home, target string) (ImageInfo, error) {
	return InspectImagePlatform(home, target, "")
}

// InspectImagePlatform selects a cached variant of a reference.
func InspectImagePlatform(home storage.Home, target, platform string) (ImageInfo, error) {
	home, err := home.Managed()
	if err != nil {
		return ImageInfo{}, err
	}
	var info ImageInfo
	err = withStoreReadLock(home.Path("oci"), func() error {
		img, _, err := findImage(home, target, platform, false)
		if err == nil {
			info = img.ImageInfo
		}
		return err
	})
	return info, err
}

// ImageRemoval reports the tags and platform digest actually removed.
type ImageRemoval struct {
	Untagged []string
	Deleted  string
}

// RemoveImage removes a tag, or the complete image when addressed by ID or
// its last known tag. A named container keeps its platform digest pinned.
func RemoveImage(home storage.Home, target string) (ImageRemoval, error) {
	return RemoveImagePlatform(home, target, "")
}

// RemoveImagePlatform removes only the selected variant and its aliases.
func RemoveImagePlatform(home storage.Home, target, platform string) (ImageRemoval, error) {
	var result ImageRemoval
	home, err := home.Managed()
	if err != nil {
		return result, err
	}
	dir := home.Path("oci")
	err = withStoreLock(dir, func() error {
		img, tag, err := findImage(home, target, platform, true)
		if err != nil {
			return err
		}
		if tag != "" && len(img.References) > 1 {
			if err := os.Remove(platformRefPath(dir, tag, img.Platform)); err != nil {
				return err
			}
			result.Untagged = []string{tag}
			return nil
		}
		if img.usedBy != "" {
			return fmt.Errorf("image %s is in use by container %q", img.Digest, img.usedBy)
		}
		for _, path := range img.aliases {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
		result.Untagged = img.References
		if err := os.RemoveAll(img.path); err != nil {
			return err
		}
		result.Deleted = img.Digest
		return nil
	})
	return result, err
}
