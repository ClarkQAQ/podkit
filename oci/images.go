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

func imageRecords(home storage.Home, hint name.Reference) (map[string]*imageRecord, error) {
	dir := home.Path("oci")
	entries, err := os.ReadDir(filepath.Join(dir, "images"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	images := make(map[string]*imageRecord)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		digest := "sha256:" + entry.Name()
		if len(entry.Name()) == 128 {
			digest = "sha512:" + entry.Name()
		}
		if _, err := v1.NewHash(digest); err != nil {
			continue
		}
		path := filepath.Join(dir, "images", entry.Name())
		root, err := os.Stat(filepath.Join(path, "rootfs.tar"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		cfg, err := os.Stat(filepath.Join(path, "config.json"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		images[digest] = &imageRecord{path: path, ImageInfo: ImageInfo{
			Digest: digest, References: []string{}, Size: root.Size() + cfg.Size(), Created: root.ModTime(),
		}}
	}
	if len(images) == 0 {
		return images, nil
	}

	// A legacy ref filename is a one-way hash. Only recover a container's
	// original tag when both its hashed filename and pinned digest match.
	bindings, err := listBindings(home)
	if err != nil {
		return nil, err
	}
	known := map[[2]string]string{}
	for _, c := range bindings {
		if img := images[c.Digest]; img != nil {
			img.usedBy = c.Name
			known[[2]string{canonicalRefPath(dir, c.Reference), c.Digest}] = c.Reference
		}
	}
	refs, err := os.ReadDir(filepath.Join(dir, "refs"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range refs {
		if !entry.Type().IsRegular() || len(entry.Name()) != 64 {
			continue
		}
		path := filepath.Join(dir, "refs", entry.Name())
		digest, reference, err := readRef(path)
		if err != nil {
			return nil, err
		}
		img := images[digest]
		if img == nil {
			continue
		}
		img.aliases = append(img.aliases, path)
		if reference == "" {
			if hint != nil && path == refPath(dir, hint) {
				reference = hint.Name()
			} else {
				reference = known[[2]string{path, digest}]
			}
		}
		if reference != "" && !strings.Contains(reference, "@") {
			img.References = append(img.References, reference)
		}
	}
	for _, img := range images {
		slices.Sort(img.References)
	}
	return images, nil
}

// ListImages lists locally cached images, newest first. It never contacts a registry.
func ListImages(home storage.Home) ([]ImageInfo, error) {
	home, err := home.Managed()
	if err != nil {
		return nil, err
	}
	var result []ImageInfo
	err = withStoreReadLock(home.Path("oci"), func() error {
		images, err := imageRecords(home, nil)
		if err != nil {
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

func findImage(home storage.Home, target string) (*imageRecord, string, error) {
	ref, _ := name.ParseReference(target)
	images, err := imageRecords(home, ref)
	if err != nil {
		return nil, "", err
	}
	if ref != nil {
		path := refPath(home.Path("oci"), ref)
		for _, img := range images {
			if slices.Contains(img.aliases, path) {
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
	var match *imageRecord
	for digest, img := range images {
		algo, id, _ := strings.Cut(digest, ":")
		prefix := strings.TrimPrefix(target, algo+":")
		if prefix == "" || !strings.HasPrefix(id, prefix) {
			continue
		}
		if match != nil {
			return nil, "", fmt.Errorf("ambiguous image ID %q", target)
		}
		match = img
	}
	if match == nil {
		return nil, "", fmt.Errorf("image %q is not cached: %w", target, os.ErrNotExist)
	}
	return match, "", nil
}

// InspectImage looks up a local reference, digest, or unique ID prefix.
func InspectImage(home storage.Home, target string) (ImageInfo, error) {
	home, err := home.Managed()
	if err != nil {
		return ImageInfo{}, err
	}
	var info ImageInfo
	err = withStoreReadLock(home.Path("oci"), func() error {
		img, _, err := findImage(home, target)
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
	var result ImageRemoval
	home, err := home.Managed()
	if err != nil {
		return result, err
	}
	dir := home.Path("oci")
	err = withStoreLock(dir, func() error {
		img, tag, err := findImage(home, target)
		if err != nil {
			return err
		}
		if tag != "" && len(img.References) > 1 {
			if err := os.Remove(canonicalRefPath(dir, tag)); err != nil {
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
