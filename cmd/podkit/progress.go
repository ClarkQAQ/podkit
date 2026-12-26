package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit/oci"
)

type pullOutput struct {
	out   io.Writer
	tty   bool
	last  time.Time
	width int
}

func (p *pullOutput) show(e oci.Progress) {
	var line string
	switch e.Stage {
	case oci.Pulling:
		line = "Pulling " + e.Reference
	case oci.Downloading, oci.LayerComplete:
		if e.Stage == oci.Downloading {
			if !p.tty || p.width > 0 && e.Downloaded != e.Total && time.Since(p.last) < 100*time.Millisecond {
				return
			}
			p.last = time.Now()
		}
		id := strings.TrimPrefix(e.Digest, "sha256:")
		line = fmt.Sprintf("[%d/%d] %.12s ", e.Layer, e.Layers, id)
		if e.Stage == oci.LayerComplete {
			line += "Downloaded " + byteSize(e.Downloaded)
		} else if e.Total > 0 {
			percent := min(100, int(100*float64(e.Downloaded)/float64(e.Total)))
			bar := strings.Repeat("=", percent/5) + strings.Repeat(" ", 20-percent/5)
			line += fmt.Sprintf("[%s] %3d%% %s/%s", bar, percent, byteSize(e.Downloaded), byteSize(e.Total))
		} else {
			line += "Downloading " + byteSize(e.Downloaded)
		}
	case oci.Merging:
		line = "Merging layers"
	case oci.PullComplete:
		line = "Pull complete " + e.Digest
	}
	if p.width > 0 {
		fmt.Fprint(p.out, "\r")
	}
	fmt.Fprintf(p.out, "%-*s", p.width, line)
	p.width = len(line)
	if e.Stage != oci.Downloading {
		p.finish()
	}
}

func (p *pullOutput) finish() {
	if p.width > 0 {
		fmt.Fprintln(p.out)
		p.width = 0
	}
}

func byteSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	size := float64(n) / 1024
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	for size >= 1024 && len(units) > 1 {
		size /= 1024
		units = units[1:]
	}
	return fmt.Sprintf("%.1f %s", size, units[0])
}
