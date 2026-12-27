package compose

import (
	"fmt"
	"path"
	"strings"

	"github.com/compose-spec/compose-go/v2/types"
)

const sizeKey = "x-podkit-size"

func ParseSize(value any) (int64, error) {
	var size types.UnitBytes
	if err := size.DecodeMapstructure(value); err != nil {
		return 0, err
	}
	if value == nil || size < 0 {
		return 0, fmt.Errorf("expected a non-negative size, got %v", value)
	}
	// UnitBytes rounds fractional units down. Only an explicit zero
	// may remove a stored limit.
	if raw, ok := value.(string); ok && size == 0 {
		if i := strings.IndexAny(raw, "eE"); i >= 0 {
			raw = raw[:i]
		}
		if strings.ContainsAny(raw, "123456789") {
			return 0, fmt.Errorf("size %v is smaller than one byte", value)
		}
	}
	return int64(size), nil
}

// StorageSizes maps guest paths to explicit limits. An absent key inherits
// the stored limit, while an explicit zero clears it.
func StorageSizes(p *types.Project, s types.ServiceConfig) (map[string]int64, error) {
	sizes := map[string]int64{}
	add := func(target string, ext types.Extensions) error {
		raw, ok := ext[sizeKey]
		if !ok {
			return nil
		}
		size, err := ParseSize(raw)
		if err != nil {
			return fmt.Errorf("%s for %s: %w", sizeKey, target, err)
		}
		target = path.Clean(target)
		if old, ok := sizes[target]; ok && old != size {
			return fmt.Errorf("%s: conflicting sizes for %s", sizeKey, target)
		}
		sizes[target] = size
		return nil
	}
	if err := add("/", s.Extensions); err != nil {
		return nil, err
	}
	targets := map[string][]string{}
	for _, m := range s.Volumes {
		if m.Type == types.VolumeTypeVolume {
			if _, ok := m.Extensions[sizeKey]; ok {
				return nil, fmt.Errorf("set %s on volumes.%s", sizeKey, m.Source)
			}
			name := p.Volumes[m.Source].Name
			targets[name] = append(targets[name], m.Target)
			continue
		}
		if err := add(m.Target, m.Extensions); err != nil {
			return nil, err
		}
	}
	// Different services can refer to one physical volume by different
	// Compose keys. Apply the shared size even if only one service starts.
	for _, v := range p.Volumes {
		for _, target := range targets[v.Name] {
			if err := add(target, v.Extensions); err != nil {
				return nil, err
			}
		}
	}
	return sizes, nil
}
