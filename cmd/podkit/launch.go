package main

import (
	"encoding/json"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit/network/local"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Save CLI overrides and the assigned local address. Image defaults come
// from the pinned manifest on every launch.
type launchConfig struct {
	HealthStartInterval time.Duration      `json:"health_start_interval,omitempty"`
	Project             string             `json:"project,omitempty"`
	Service             string             `json:"service,omitempty"`
	ConfigHash          string             `json:"config_hash,omitempty"`
	ImageDigest         string             `json:"image_digest,omitempty"`
	Entrypoint          []string           `json:"entrypoint,omitzero"`
	Healthcheck         *v1.HealthConfig   `json:"healthcheck,omitempty"`
	Volumes             []volumeMount      `json:"volumes,omitempty"`
	Detached            bool               `json:"detached,omitempty"`
	Interactive         bool               `json:"interactive,omitempty"`
	Args                []string           `json:"args,omitzero"`
	Ports               []string           `json:"ports,omitempty"`
	Env                 map[string]string  `json:"env,omitempty"`
	Mounts              mounts             `json:"mounts,omitempty"`
	StorageSizes        storageSizes       `json:"storage_sizes,omitempty"`
	StoragePending      bool               `json:"storage_pending,omitempty"`
	Hostname            string             `json:"hostname,omitempty"`
	User                string             `json:"user,omitempty"`
	Capabilities        uint64             `json:"capabilities,omitempty"`
	Dir                 string             `json:"dir,omitempty"`
	Network             string             `json:"network,omitempty"`
	IPAddress           netip.Addr         `json:"ip_address,omitzero"`
	NetworkAliases      []string           `json:"network_aliases,omitempty"`
	Networks            []local.Attachment `json:"networks,omitempty"`
	MemoryMiB           int                `json:"memory_mib,omitempty"`
	CPUs                int                `json:"cpus,omitempty"`
	Interpret           bool               `json:"interpreter,omitempty"`
	TTY                 *bool              `json:"tty,omitempty"`
}

func (cfg *launchConfig) addCapability(name string) error {
	switch strings.TrimPrefix(strings.ToUpper(name), "CAP_") {
	case "SYS_ADMIN":
		cfg.Capabilities |= 1 << 21
	case "SYS_CHROOT":
		cfg.Capabilities |= 1 << 18
	default:
		return errors.New("expected SYS_ADMIN or SYS_CHROOT")
	}
	return nil
}

// Register the hostname for this lease without saving it as a user-supplied alias.
func (cfg launchConfig) dnsAliases(name string) []string {
	host := strings.TrimSuffix(cfg.Hostname, ".")
	if host == "" {
		return cfg.NetworkAliases
	}
	matchesHost := func(alias string) bool { return strings.EqualFold(host, alias) }
	if matchesHost(name) {
		return slices.DeleteFunc(slices.Clone(cfg.NetworkAliases), matchesHost)
	}
	if slices.ContainsFunc(cfg.NetworkAliases, matchesHost) {
		return cfg.NetworkAliases
	}
	return append(slices.Clip(cfg.NetworkAliases), host)
}

func readLaunch(dir string) (launchConfig, error) {
	var cfg launchConfig
	data, err := os.ReadFile(filepath.Join(dir, "launch.json"))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &cfg)
	}
	return cfg, err
}

// Older workers only recorded their IP in running.json. Preserve it
// before the worker releases the lease on stop or restart.
func saveLegacyIP(dir, address string) error {
	if address == "" {
		return nil
	}
	cfg, err := readLaunch(dir)
	if err != nil || cfg.IPAddress.IsValid() || cfg.Network == "" || cfg.Network == "direct" || strings.Contains(cfg.Network, "://") {
		return nil
	}
	cfg.IPAddress, err = netip.ParseAddr(address)
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(dir, "launch.json"), cfg)
}

func writeJSON(path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Split combined switches only before the image name. Flag values and
// guest arguments such as "sh -it" must pass through unchanged.
func runFlags(fs *flag.FlagSet, args []string) []string {
	var expanded []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "--" || arg == "-" {
			return append(expanded, args[i:]...)
		}
		if len(arg) > 2 && strings.Trim(arg[1:], "dit") == "" {
			for _, r := range arg[1:] {
				expanded = append(expanded, "-"+string(r))
			}
			continue
		}
		expanded = append(expanded, arg)
		key := strings.TrimLeft(arg, "-")
		if f := fs.Lookup(key); f != nil && i+1 < len(args) {
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !b.IsBoolFlag() {
				i++
				expanded = append(expanded, args[i])
			}
		}
	}
	return expanded
}
