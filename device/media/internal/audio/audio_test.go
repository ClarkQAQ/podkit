package audio

import (
	"context"
	"errors"
	"testing"
)

func TestRejectInvalidFormatBeforeOpeningDevice(t *testing.T) {
	for _, cfg := range []Config{
		{Format: Format{0, 2}},
		{Format: Format{48000, 0}},
		{Format: Format{48000, 3}},
		{DeviceID: "a\x00b", Format: Format{44100, 2}},
	} {
		if err := cfg.validate(); err == nil {
			t.Fatalf("accepted %+v", cfg)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := OpenInput(ctx, Config{Format: Format{44100, 2}}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
