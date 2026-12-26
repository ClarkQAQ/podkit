package oci

import (
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
)

type PullStage string

const (
	Pulling       PullStage = "pulling"
	Downloading   PullStage = "downloading"
	LayerComplete PullStage = "layer complete"
	Merging       PullStage = "merging"
	PullComplete  PullStage = "pull complete"
)

// Progress describes a registry pull. Layer numbers start at one. Byte counts
// refer to the layer blob as transferred, before decompression.
type Progress struct {
	Stage             PullStage
	Reference         string
	Digest            string // Layer digest during download, image digest on completion.
	Layer, Layers     int
	Downloaded, Total int64
}

// Count the registry's verified blob stream underneath its gzip/zstd reader.
type progressLayer struct {
	v1.Layer
	event  Progress
	report func(Progress)
}

func (p *progressLayer) track() (v1.Layer, error) {
	h, err := p.Digest()
	if err != nil {
		return nil, err
	}
	size, err := p.Size()
	if err != nil {
		return nil, err
	}
	p.event.Digest, p.event.Total = h.String(), size
	p.report(p.event)
	return partial.CompressedToLayer(p)
}

func (p *progressLayer) Compressed() (io.ReadCloser, error) {
	r, err := p.Layer.Compressed()
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.TeeReader(r, p), r}, nil
}

func (p *progressLayer) Write(b []byte) (int, error) {
	p.event.Downloaded += int64(len(b))
	p.report(p.event)
	return len(b), nil
}
