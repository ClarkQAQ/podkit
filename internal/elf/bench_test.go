package elf

import (
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"testing"
)

func BenchmarkLoad(b *testing.B) {
	fs, err := vfs.Load(testguest.Open(b))
	if err != nil {
		b.Fatal(err)
	}
	defer fs.Close()
	cfg := Config{Path: "/bin/true", Executable: fs.Executable, Args: []string{"true"}, MemoryMiB: 256}
	var loader Loader
	img, err := loader.Load(cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("image", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := loader.Load(cfg); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fork", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			img.Space.Fork()
		}
	})
}
