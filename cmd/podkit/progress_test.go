package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/oci"
)

func TestPullOutput(t *testing.T) {
	var out strings.Builder
	p := pullOutput{out: &out}
	p.show(oci.Progress{Stage: oci.Pulling, Reference: "alpine"})
	e := oci.Progress{Stage: oci.Downloading, Layer: 1, Layers: 1, Digest: "sha256:1234567890abcdef", Total: 4096}
	p.show(e)
	e.Downloaded = 2048
	p.show(e)
	e.Stage, e.Downloaded = oci.LayerComplete, e.Total
	p.show(e)
	p.show(oci.Progress{Stage: oci.Merging})
	p.show(oci.Progress{Stage: oci.PullComplete, Digest: "sha256:image"})
	p.finish()
	want := "Pulling alpine\n[1/1] 1234567890ab Downloaded 4.0 KiB\nMerging layers\nPull complete sha256:image\n"
	if out.String() != want {
		t.Fatalf("plain output: %q", out.String())
	}

	out.Reset()
	p.tty = true
	e.Stage, e.Downloaded = oci.Downloading, 0
	p.show(e)
	n := out.Len()
	e.Downloaded = 1024
	p.last = time.Now().Add(time.Second)
	p.show(e)
	if out.Len() != n {
		t.Error("unthrottled terminal refresh")
	}
	p.last = time.Time{}
	p.show(e)
	p.finish()
	if got := out.String(); strings.Count(got, "\r") != 1 || !strings.Contains(got, "25% 1.0 KiB/4.0 KiB") || !strings.HasSuffix(got, "\n") {
		t.Errorf("interrupted download: %q", got)
	}
}
