package main

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
)

// Save explicit CLI overrides. The image's own defaults come from its
// pinned manifest on every launch, including containers created by older CLIs.
type launchConfig struct {
	Detached       bool              `json:"detached,omitempty"`
	Interactive    bool              `json:"interactive,omitempty"`
	Args           []string          `json:"args,omitempty"`
	Ports          []string          `json:"ports,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Mounts         mounts            `json:"mounts,omitempty"`
	Hostname       string            `json:"hostname,omitempty"`
	User           string            `json:"user,omitempty"`
	Dir            string            `json:"dir,omitempty"`
	Network        string            `json:"network,omitempty"`
	NetworkAliases []string          `json:"network_aliases,omitempty"`
	MemoryMiB      int               `json:"memory_mib,omitempty"`
	CPUs           int               `json:"cpus,omitempty"`
	Interpret      bool              `json:"interpreter,omitempty"`
	TTY            *bool             `json:"tty,omitempty"`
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
