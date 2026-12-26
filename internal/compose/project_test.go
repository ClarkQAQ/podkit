package compose

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProject(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("COMPOSE_PROJECT_NAME", "shell")
	t.Setenv("FROM_SHELL", "shell-value")
	for file, data := range map[string]string{
		".env":       "APP=test\nFROM_SHELL=dotenv\n",
		"config.env": "SECOND=two\n",
		"compose.yaml": `name: project
services:
  api:
    build: .
    image: ${APP}:dev
    env_file: config.env
    environment:
      FIRST: ${FROM_SHELL}
    depends_on: [db]
    networks: [backend,frontend]
    volumes: ['./code:/app:ro']
  web:
    image: nginx
    networks: [frontend]
  db:
    image: redis
    volumes: [data:/data]
    networks: [backend]
networks:
  frontend:
  backend:
volumes:
  data:
`} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	p, err := Load(t.Context(), Options{Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	s := p.Services["api"]
	if err := Validate(p, p.ServiceNames()); err != nil {
		t.Fatal(err)
	}
	if p.Name != "test" || Image(p.Name, s) != "test:dev" || s.Build.Context != dir || Container(p.Name, s) != "test-api-1" || s.Volumes[0].Source != filepath.Join(dir, "code") ||
		*s.Environment["FIRST"] != "shell-value" || *s.Environment["SECOND"] != "two" || p.Volumes["data"].Name != "test_data" || p.Networks["frontend"].Name != "test_frontend" {
		out, _ := p.MarshalYAML()
		t.Fatalf("unexpected project:\n%s", out)
	}
	for _, tc := range []struct {
		selectNames []string
		include     bool
		want        []string
	}{
		{nil, true, []string{"db", "api", "web"}},
		{[]string{"api"}, true, []string{"db", "api"}},
		{[]string{"api"}, false, []string{"api"}},
		{[]string{"api", "db"}, false, []string{"db", "api"}},
	} {
		got, err := Order(p, tc.selectNames, tc.include)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("order: %v %v; want %v", got, err, tc.want)
		}
	}
	if _, err := Order(p, []string{"missing"}, true); err == nil {
		t.Error("unknown service accepted")
	}
}

func TestProjectValidation(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct{ config, field string }{
		{"unsupported: true", "unsupported"},
		{"privileged: true", "privileged"},
		{"depends_on: [missing]", "missing"},
		{"depends_on: [api]", "cycle"},
		{"build: { context: https://example.org/src }", "build.context"},
		{"scale: 2", "replica"},
		{"networks: { default: { ipv4_address: 10.1.2.1 } }\nnetworks: { default: { ipam: { config: [{ subnet: 10.1.2.0/24 }] } } }", "ipv4_address"},
		{"networks: [default]\nnetworks: { default: { ipam: { config: [{ subnet: 10.1.2.0/24, ip_range: 10.1.2.0/28 }] } } }", "ip_range"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			data := "services:\n  api:\n    image: alpine\n    " + tc.config + "\n"
			if err := os.WriteFile("compose.yaml", []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			p, err := Load(t.Context(), Options{Name: "demo"})
			if err == nil {
				err = Validate(p, p.ServiceNames())
			}
			if err == nil || !strings.Contains(err.Error(), "compose.yaml") || !strings.Contains(err.Error(), "api") || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected file, service and %q in error, got %v", tc.field, err)
			}
		})
	}
}

func TestProjectDiscovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sample")
	work := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(work, 0755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	for _, name := range []string{"COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "PODKIT_TEST_TAG"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	for file, data := range map[string]string{
		"docker-compose.yml": "services:\n  api:\n    image: example:${PODKIT_TEST_TAG}\n",
		".env":               "PODKIT_TEST_TAG=default\n",
		"explicit.env":       "PODKIT_TEST_TAG=override\n",
		"name.yml":           "name: from-file\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(opts Options, name, image string) {
		t.Helper()
		p, err := Load(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name != name || p.Services["api"].Image != image {
			t.Fatalf("got %q %q, want %q %q", p.Name, p.Services["api"].Image, name, image)
		}
	}
	check(Options{}, "sample", "example:default")
	opts := Options{Files: []string{"../docker-compose.yml", "../name.yml"}, EnvFiles: []string{"../explicit.env"}}
	check(opts, "from-file", "example:override")
	t.Setenv("COMPOSE_PROJECT_NAME", "from-env")
	check(opts, "from-env", "example:override")
	opts.Name = "explicit"
	check(opts, "explicit", "example:override")
}
