package compose

import (
	"maps"
	"math"
	"os"
	"strings"
	"testing"
)

func TestParseStorageSize(t *testing.T) {
	for value, want := range map[string]int64{
		"0e3": 0, "0.0KiB": 0, "1.5KiB": 1536, "9223372036854775807": math.MaxInt64,
	} {
		if got, err := ParseSize(value); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v, want %d", value, got, err, want)
		}
	}
}

func TestStorageSizes(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("ROOT_SIZE", "1GiB")
	const base = `services:
  api:
    image: alpine
    x-podkit-size: ${ROOT_SIZE}
    volumes:
      - type: bind
        source: .
        target: /work
        x-podkit-size: 2MiB
      - db:/data
volumes:
  db:
    name: existing
    external: true
    x-podkit-size: 8192
`
	const override = `services:
  api:
    x-podkit-size: 0
`
	for file, data := range map[string]string{"base.yaml": base, "override.yaml": override} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(root int64, files ...string) []byte {
		t.Helper()
		p, err := Load(t.Context(), Options{Name: "demo", Files: files})
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(p, p.ServiceNames()); err != nil {
			t.Fatal(err)
		}
		got, err := StorageSizes(p, p.Services["api"])
		if err != nil || !maps.Equal(got, map[string]int64{"/": root, "/work": 2 << 20, "/data": 8192}) {
			t.Fatalf("storage sizes: %v, %v", got, err)
		}
		out, err := p.MarshalYAML()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	check(1<<30, "base.yaml")
	out := check(0, "base.yaml", "override.yaml")
	if err := os.WriteFile("resolved.yaml", out, 0600); err != nil {
		t.Fatal(err)
	}
	check(0, "resolved.yaml")
}

func TestInvalidStorageSizes(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, config := range []string{
		"x-podkit-size: -1",
		"x-podkit-size: 0.0001KiB",
		"x-podkit-size: 1XB",
		"x-podkit-size: true",
		"volumes: [{type: bind, source: ., target: /work, x-podkit-size: 10XX}]",
		"volumes: [{type: volume, source: db, target: /data, x-podkit-size: 4k}]\nvolumes: {db: {}}",
		"volumes: [db:/data]\nvolumes: {db: {x-podkit-size: -4}}",
	} {
		data := "services:\n  api:\n    image: alpine\n    " + config + "\n"
		if err := os.WriteFile("compose.yaml", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(t.Context(), Options{Name: "demo"})
		if err == nil {
			err = Validate(p, p.ServiceNames())
		}
		if err == nil || !strings.Contains(err.Error(), sizeKey) {
			t.Errorf("invalid configuration %q: %v", config, err)
		}
	}
}

func TestExternalVolumeAliasSizes(t *testing.T) {
	t.Chdir(t.TempDir())
	const config = `services:
  api:
    image: alpine
    volumes: [alias:/data]
  db:
    image: alpine
    volumes: [files:/storage]
volumes:
  alias: {name: shared, external: true}
  files: {name: shared, external: true, x-podkit-size: 1KiB}
`
	if err := os.WriteFile("compose.yaml", []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(t.Context(), Options{Name: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(p, p.ServiceNames()); err != nil {
		t.Fatal(err)
	}
	sizes, err := StorageSizes(p, p.Services["api"])
	if err != nil || !maps.Equal(sizes, map[string]int64{"/data": 1024}) {
		t.Fatalf("external volume alias: %v, %v", sizes, err)
	}
}
