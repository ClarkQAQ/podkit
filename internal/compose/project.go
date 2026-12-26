// Package compose loads a local Compose project and orders its services.
package compose

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/compose-spec/compose-go/v2/cli"
	"github.com/compose-spec/compose-go/v2/types"
)

type Options struct {
	Name            string
	Files, EnvFiles []string
}

func Load(ctx context.Context, o Options) (*types.Project, error) {
	opts, err := cli.NewProjectOptions(o.Files, cli.WithName(o.Name),
		cli.WithOsEnv, cli.WithEnvFiles(o.EnvFiles...), cli.WithDotEnv,
		cli.WithConfigFileEnv, cli.WithDefaultConfigPath,
		// File discovery can change the project directory and its .env file.
		cli.WithEnvFiles(o.EnvFiles...), cli.WithDotEnv,
		cli.WithDefaultProfiles(), cli.WithResolvedPaths(true), cli.WithDiscardEnvFile)
	if err != nil {
		return nil, err
	}
	if len(opts.ConfigPaths) == 0 {
		return nil, fmt.Errorf("no Compose file found")
	}
	project, err := opts.LoadProject(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", strings.Join(opts.ConfigPaths, ", "), err)
	}
	if err := project.CheckContainerNameUnicity(); err != nil {
		return nil, err
	}
	return project.WithoutUnresolvedOptionalDependencies(), nil
}

func Image(project string, s types.ServiceConfig) string {
	return cmp.Or(s.Image, project+"-"+s.Name)
}

func Container(project string, s types.ServiceConfig) string {
	return cmp.Or(s.ContainerName, project+"-"+s.Name+"-1")
}

// Order is deterministic even for unrelated services. For commands without
// implicit dependencies, still order those explicitly selected together.
func Order(p *types.Project, selected []string, includeDeps bool) ([]string, error) {
	wanted := make(map[string]bool)
	for _, name := range selected {
		if _, ok := p.Services[name]; !ok {
			return nil, fmt.Errorf("no such service: %s", name)
		}
		wanted[name] = true
	}
	var result []string
	seen := make(map[string]bool)
	var visit func(string) error
	visit = func(name string) error {
		if done, ok := seen[name]; ok {
			if !done {
				return fmt.Errorf("dependency cycle at service %q", name)
			}
			return nil
		}
		seen[name] = false
		s, ok := p.Services[name]
		if !ok {
			return fmt.Errorf("no such service: %s", name)
		}
		for _, dep := range slices.Sorted(maps.Keys(s.DependsOn)) {
			if err := visit(dep); err != nil {
				return err
			}
		}
		seen[name] = true
		if includeDeps || len(wanted) == 0 || wanted[name] {
			result = append(result, name)
		}
		return nil
	}
	for _, name := range p.ServiceNames() {
		if len(wanted) == 0 || wanted[name] {
			if err := visit(name); err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

func Subnet(n types.NetworkConfig) (netip.Prefix, error) {
	if n.Ipam.Driver != "" && n.Ipam.Driver != "default" || len(n.Ipam.Options) > 0 {
		return netip.Prefix{}, fmt.Errorf("network %s: unsupported ipam driver or options", n.Name)
	}
	if len(n.Ipam.Config) == 0 {
		return netip.Prefix{}, nil
	}
	if len(n.Ipam.Config) != 1 || n.Ipam.Config[0] == nil {
		return netip.Prefix{}, fmt.Errorf("network %s: expected a single IPv4 subnet", n.Name)
	}
	ipam := n.Ipam.Config[0]
	if err := fields(ipam, "subnet"); err != nil {
		return netip.Prefix{}, fmt.Errorf("network %s ipam: %w", n.Name, err)
	}
	prefix, err := netip.ParsePrefix(ipam.Subnet)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("network %s: invalid IPv4 subnet %q", n.Name, ipam.Subnet)
	}
	return prefix, nil
}

func Dockerfile(b *types.BuildConfig) string {
	// compose-go injects Dockerfile when unspecified. Let the builder
	// discover Containerfile as well when there is no Dockerfile.
	if b.Dockerfile == "Dockerfile" || b.Dockerfile == "" {
		return ""
	}
	if filepath.IsAbs(b.Dockerfile) {
		return b.Dockerfile
	}
	return filepath.Join(b.Context, b.Dockerfile)
}
