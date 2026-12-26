package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestHostnameAliases(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		want       []string
	}{
		{"web", "", []string{"api"}},
		{"web", "WEB", []string{"api"}},
		{"web", "API", []string{"api"}},
		{"api", "API", nil},
		{"", "origin", []string{"api", "origin"}},
		{"web", "origin.lan.", []string{"api", "origin.lan"}},
	} {
		cfg := launchConfig{Hostname: tc.host, NetworkAliases: []string{"api"}}
		if got := cfg.dnsAliases(tc.name); !slices.Equal(got, tc.want) {
			t.Errorf("name %q hostname %q: aliases %q, want %q", tc.name, tc.host, got, tc.want)
		}
	}
}

func TestNetworkCommands(t *testing.T) {
	cwd := t.TempDir()
	t.Setenv("HOME", cwd)
	t.Setenv("USERPROFILE", cwd)
	home := storage.Home(filepath.Join(cwd, "state"))
	checkCLI(t, cwd, 0, networkUsage+"\n", "network", "--help")
	checkCLI(t, cwd, 0, "NAME    SUBNET        MEMBERS\npodkit  10.89.0.0/24  0\n", "network", "ls", "--home", "state")
	checkCLI(t, cwd, 0, `{
  "name": "podkit",
  "subnet": "10.89.0.0/24",
  "members": []
}
`, "--home", "state", "network", "inspect", "podkit")
	checkCLI(t, cwd, 0, "app\n", "--home", "state", "network", "create", "app")
	n, err := local.Inspect(home, "app")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := local.Join(home, "app", "api", "backend")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	n.Members = []local.Member{{Name: "api", Address: peer.Address(), Aliases: []string{"backend"}}}
	data, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, string(data)+"\n", "network", "inspect", "--home=state", "app")
	table := "NAME    SUBNET        MEMBERS\napp     10.89.1.0/24  1\npodkit  10.89.0.0/24  0\n"
	checkCLI(t, cwd, 0, table, "network", "--home", "state", "ls")
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	checkCLI(t, cwd, 0, "app\npodkit\n", "--home=state", "network", "list", "--quiet")
	checkCLI(t, cwd, 0, "dev\n", "network", "create", "dev")
	checkCLI(t, cwd, 0, "dev\npodkit\n", "network", "ls", "--home", ".podkit", "-q")
	checkCLI(t, cwd, 0, "web\n", "network", "create", "--home", "state", "web")
	checkCLI(t, cwd, 0, "web\napp\n", "network", "remove", "--home", "state", "web", "app")
	checkCLI(t, cwd, 0, "podkit\n", "network", "ls", "--home", "state", "-q")
}

func TestNetworkCommandErrors(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{
		{"unknown"}, {"create"}, {"create", "one", "two"}, {"ls", "extra"},
		{"inspect"}, {"inspect", "one", "two"}, {"rm"},
	} {
		if code, err := run(append([]string{"--home", home, "network"}, args...)); code != 2 || err == nil {
			t.Errorf("network %q: exit %d, err %v", args, code, err)
		}
	}
	if _, err := local.Create(storage.Home(home), "app"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"create", "app"}, {"create", "podkit"}, {"rm", "podkit"}, {"inspect", "missing"}, {"rm", "missing", "app"}} {
		if code, err := run(append([]string{"--home", home, "network"}, args...)); code != 1 || err == nil {
			t.Errorf("network %q: exit %d, err %v", args, code, err)
		}
	}
	if nets, err := local.List(storage.Home(home)); err != nil || len(nets) != 1 || nets[0].Name != "podkit" {
		t.Fatalf("multi-remove left networks: %v, %v", nets, err)
	}
}
