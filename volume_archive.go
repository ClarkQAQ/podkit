package podkit

import (
	"context"
	"io"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// ExportVolume streams a stopped, private named volume as a portable tar.
// Stop all users of the volume before exporting it.
func ExportVolume(ctx context.Context, dir string, dst io.Writer) error {
	return vfs.ExportVolume(ctx, dir, dst)
}

// ImportVolume restores a volume into an unused directory. File ownership
// is remapped to the destination's inode numbers.
func ImportVolume(ctx context.Context, dir string, src io.Reader) error {
	return vfs.ImportVolume(ctx, dir, src)
}
