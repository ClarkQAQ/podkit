package compose

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/compose-spec/compose-go/v2/types"
)

// The Compose specification supports more features than this runtime. Report
// unsupported settings before touching images, volumes or running services.
func Validate(p *types.Project, services []string) error {
	files := strings.Join(p.ComposeFiles, ", ")
	if len(p.Jobs) > 0 {
		return fmt.Errorf("%s: unsupported Compose field jobs", files)
	}
	seen := map[string]string{}
	for _, name := range services {
		s := p.Services[name]
		if err := validateService(p, s); err != nil {
			return fmt.Errorf("%s: services.%s: %w", files, name, err)
		}
		container := Container(p.Name, s)
		if other, ok := seen[container]; ok {
			return fmt.Errorf("services %s and %s both use %q", name, other, container)
		}
		seen[container] = name
	}
	return nil
}

func fields(o any, supported string) error {
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	for _, key := range strings.Fields(supported) {
		delete(values, key)
	}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if string(values[key]) != "{}" {
			return fmt.Errorf("unsupported field %s", key)
		}
	}
	return nil
}

func validateService(p *types.Project, s types.ServiceConfig) error {
	if err := fields(s, `image build command entrypoint depends_on deploy scale restart profiles pull_policy
		container_name hostname platform environment env_file labels user working_dir cap_add
		cpus mem_limit volumes ports networks network_mode expose tty stdin_open healthcheck stop_grace_period`); err != nil {
		return err
	}
	if s.GetScale() != 1 {
		return fmt.Errorf("only one replica per service is supported")
	}
	if _, err := StorageSizes(p, s); err != nil {
		return err
	}
	if s.Restart != "" && s.Restart != "no" {
		return fmt.Errorf("unsupported restart policy %s", s.Restart)
	}
	switch s.PullPolicy {
	case "", "always", "missing", "if_not_present", "never":
	case "build":
		if s.Build == nil {
			return fmt.Errorf("pull_policy build requires build")
		}
	default:
		return fmt.Errorf("unsupported pull_policy %q", s.PullPolicy)
	}
	if d := s.Deploy; d != nil {
		if err := fields(d, "replicas resources"); err != nil {
			return fmt.Errorf("deploy: %w", err)
		}
		if d.Resources.Reservations != nil {
			return fmt.Errorf("unsupported deploy.resources.reservations")
		}
		if limits := d.Resources.Limits; limits != nil {
			if err := fields(limits, "cpus memory"); err != nil {
				return fmt.Errorf("deploy.resources.limits: %w", err)
			}
		}
	}
	if b := s.Build; b != nil {
		if err := fields(b, "context dockerfile args target no_cache pull tags platforms"); err != nil {
			return fmt.Errorf("build: %w", err)
		}
		if len(b.Platforms) > 1 {
			return fmt.Errorf("build.platforms: select one platform")
		}
		if strings.Contains(b.Context, "://") || strings.HasPrefix(b.Context, "git@") {
			return fmt.Errorf("build.context requires a local directory")
		}
	}
	switch s.NetworkMode {
	case "", "none", "off", "direct":
	default:
		return fmt.Errorf("unsupported network_mode %q", s.NetworkMode)
	}
	for _, key := range s.NetworksByPriority() {
		n := p.Networks[key]
		if n.Driver != "" && n.Driver != "bridge" || n.Internal || n.EnableIPv6 != nil && *n.EnableIPv6 || n.EnableIPv4 != nil && !*n.EnableIPv4 || len(n.DriverOpts) > 0 {
			return fmt.Errorf("network %s: expected a local IPv4 network", key)
		}
		prefix, err := Subnet(n)
		if err != nil {
			return err
		}
		if config := s.Networks[key]; config != nil {
			if err := fields(config, "aliases ipv4_address priority gw_priority use_service_name_alias"); err != nil {
				return fmt.Errorf("networks.%s: %w", key, err)
			}
			if config.Ipv4Address != "" {
				addr, err := netip.ParseAddr(config.Ipv4Address)
				if err != nil || !addr.Is4() {
					return fmt.Errorf("networks.%s.ipv4_address: invalid IPv4 address %q", key, config.Ipv4Address)
				}
				if !n.External {
					if !prefix.IsValid() {
						return fmt.Errorf("networks.%s.ipv4_address requires an ipam subnet or an external network", key)
					}
					info := local.Info{Name: n.Name, Subnet: prefix}
					if err := info.CheckAddress(addr); err != nil {
						return fmt.Errorf("networks.%s.ipv4_address: %w", key, err)
					}
				}
			}
		}
	}
	for _, mount := range s.Volumes {
		switch mount.Type {
		case types.VolumeTypeBind:
		case types.VolumeTypeVolume:
			if mount.Source == "" {
				return fmt.Errorf("volumes: supply a named volume or host directory for %s", mount.Target)
			}
			v := p.Volumes[mount.Source]
			if v.Driver != "" && v.Driver != "local" || len(v.DriverOpts) > 0 {
				return fmt.Errorf("unsupported volume driver for %s", mount.Source)
			}
			if mount.Volume != nil && mount.Volume.Subpath != "" {
				return fmt.Errorf("unsupported volume subpath for %s", mount.Source)
			}
		default:
			return fmt.Errorf("unsupported volume type %s", mount.Type)
		}
	}
	return nil
}
