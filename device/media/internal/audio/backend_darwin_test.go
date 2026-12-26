package audio

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"unsafe"
)

// No device enumeration, permission requests or hardware access in these tests.
type queueFixture struct {
	audioAPI
	format    streamDescription
	queued    []*queueBuffer
	starts    int
	disposals []bool
}

func newQueueFixture() *queueFixture {
	f := &queueFixture{}
	f.newOutput = func(d *streamDescription, _, _, _, _ uintptr, _ uint32, handle *uintptr) int32 {
		f.format, *handle = *d, 123
		return 0
	}
	f.newInput = f.newOutput
	f.allocate = func(_ uintptr, size uint32, ptr **queueBuffer) int32 {
		pcm := make([]int16, size/2)
		*ptr = &queueBuffer{Capacity: size, Data: &pcm[0]}
		return 0
	}
	f.enqueue = func(_ uintptr, b *queueBuffer, _ uint32, _ uintptr) int32 {
		f.queued = append(f.queued, b)
		return 0
	}
	f.start = func(_, _ uintptr) int32 { f.starts++; return 0 }
	f.dispose = func(_ uintptr, immediate bool) int32 {
		f.disposals = append(f.disposals, immediate)
		return 0
	}
	return f
}

func TestAudioQueueOutput(t *testing.T) {
	f := newQueueFixture()
	q, err := f.open(Config{Format: Format{SampleRate: 48000, Channels: 2}}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if unsafe.Sizeof(f.format) != 40 || unsafe.Offsetof(queueBuffer{}.Data) != 8 || unsafe.Offsetof(queueBuffer{}.Size) != 16 ||
		f.format.Rate != 48000 || f.format.Channels != 2 || f.format.PacketBytes != 4 || f.format.Flags != 12 {
		t.Fatalf("PCM description %+v", f.format)
	}
	samples := make([]int16, 1000)
	samples[0], samples[999] = -32768, 32767
	n, err := q.Write(t.Context(), samples)
	clear(samples)
	if err != nil || n != 1000 || len(f.queued) != 2 || q.Stats().Buffered != 500 || f.starts != 1 {
		t.Fatalf("write %d %v, stats %+v", n, err, q.Stats())
	}
	a, b := f.queued[0], f.queued[1]
	if a.Size != 1920 || b.Size != 80 || *a.Data != -32768 || unsafe.Slice(b.Data, 40)[39] != 32767 {
		t.Fatal("queue did not copy complete PCM frames")
	}
	outputDone(0, q.handle, a)
	if q.Stats().Buffered != 20 {
		t.Fatal("remaining stereo frame count")
	}
	outputDone(0, q.handle, b)
	if q.Stats().Buffered != 0 || q.Close() != nil || q.Close() != nil || !slices.Equal(f.disposals, []bool{false}) {
		t.Fatal("output drain or close")
	}
	if _, err := q.Write(t.Context(), samples); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

func TestAudioQueueInput(t *testing.T) {
	f := newQueueFixture()
	q, err := f.open(Config{Format: Format{SampleRate: 16000, Channels: 1}}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if len(f.queued) != 4 || f.starts != 1 {
		t.Fatal("input queue was not primed")
	}
	b := f.queued[0]
	b.Size = 6
	copy(unsafe.Slice(b.Data, 3), []int16{-1, 2, 3})
	inputDone(0, q.handle, b, 0, 0, 0)
	out := make([]int16, 2)
	if n, err := q.Read(t.Context(), out); err != nil || n != 2 || out[0] != -1 || out[1] != 2 || len(f.queued) != 4 {
		t.Fatalf("first read %d %v %v", n, out, err)
	}
	if n, err := q.Read(t.Context(), out); err != nil || n != 1 || out[0] != 3 || len(f.queued) != 5 || f.queued[4] != b {
		t.Fatalf("second read %d %v %v", n, out, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := q.Read(ctx, out); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := q.Close(); err != nil || !slices.Equal(f.disposals, []bool{true}) {
		t.Fatal("input disposal")
	}
}

func TestAudioQueueDeviceAndFailure(t *testing.T) {
	f := newQueueFixture()
	var released bool
	f.stringCreate = func(_ uintptr, text string, encoding uint32) uintptr {
		if text != "USB" || encoding != cfUTF8 {
			t.Fatalf("device UID %q", text)
		}
		return 42
	}
	f.release = func(ref uintptr) { released = ref == 42 }
	f.setProperty = func(_ uintptr, key uint32, ref *uintptr, size uint32) int32 {
		if key != 0x61716364 || *ref != 42 || size != 8 {
			t.Fatal("incorrect current device property")
		}
		return -50
	}
	_, err := f.open(Config{Format: Format{SampleRate: 8000, Channels: 1}, DeviceID: "555342"}, false)
	if _, ok := activeQueues.Load(uintptr(123)); err == nil || !released || ok || !slices.Equal(f.disposals, []bool{true}) {
		t.Fatalf("device failure cleanup: %v", err)
	}
}

func TestAudioQueueDevices(t *testing.T) {
	var api audioAPI
	api.size = func(id uint32, p *property, _ uint32, _ uintptr, n *uint32) int32 {
		switch {
		case id == 1 && p.selector == 0x64657623:
			*n = 8
		case id == 2 && p.scope == 0x6f757470, id == 3 && p.scope == 0x696e7074:
			*n = 4
		default:
			*n = 0
		}
		return 0
	}
	api.get = func(id uint32, p *property, _ uint32, _ uintptr, _ *uint32, out unsafe.Pointer) int32 {
		switch p.selector {
		case 0x64657623:
			*(*[2]uint32)(out) = [2]uint32{2, 3}
		case 0x644f7574:
			*(*uint32)(out) = 2
		case 0x64496e20:
			*(*uint32)(out) = 3
		case 0x75696420:
			*(*uintptr)(out) = uintptr(id)
		case 0x6c6e616d:
			*(*uintptr)(out) = uintptr(id) + 2
		}
		return 0
	}
	names := map[uintptr]string{2: "USB", 3: "MIC", 4: "输出", 5: "输入"}
	api.stringLength = func(ref uintptr) int { return len(names[ref]) }
	api.stringCopy = func(ref uintptr, b *byte, size int, _ uint32) bool {
		copy(unsafe.Slice(b, size), names[ref])
		return true
	}
	api.release = func(uintptr) {}
	for kind, want := range map[Kind]Device{
		Playback: {ID: "555342", Name: "输出", Default: true},
		Capture:  {ID: "4d4943", Name: "输入", Default: true},
	} {
		got, err := api.devices(kind)
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("devices %d: %v %v", kind, got, err)
		}
	}
}
