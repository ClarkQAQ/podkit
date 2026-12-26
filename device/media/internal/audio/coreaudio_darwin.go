package audio

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

const cfUTF8 = 0x08000100

type property struct{ selector, scope, element uint32 }

type audioAPI struct {
	newInput, newOutput           func(*streamDescription, uintptr, uintptr, uintptr, uintptr, uint32, *uintptr) int32
	inputCallback, outputCallback uintptr
	allocate                      func(uintptr, uint32, **queueBuffer) int32
	setProperty                   func(uintptr, uint32, *uintptr, uint32) int32
	enqueue                       func(uintptr, *queueBuffer, uint32, uintptr) int32
	start                         func(uintptr, uintptr) int32
	dispose                       func(uintptr, bool) int32
	size                          func(uint32, *property, uint32, uintptr, *uint32) int32
	get                           func(uint32, *property, uint32, uintptr, *uint32, unsafe.Pointer) int32
	stringCreate                  func(uintptr, string, uint32) uintptr
	stringLength                  func(uintptr) int
	stringCopy                    func(uintptr, *byte, int, uint32) bool
	release                       func(uintptr)
}

func framework(name string) (uintptr, error) {
	return purego.Dlopen("/System/Library/Frameworks/"+name+".framework/"+name, purego.RTLD_NOW|purego.RTLD_LOCAL)
}

var loadAudio = sync.OnceValues(func() (*audioAPI, error) {
	a := new(audioAPI)
	for name, bindings := range map[string]map[string]any{
		"AudioToolbox": {
			"AudioQueueNewInput": &a.newInput, "AudioQueueNewOutput": &a.newOutput,
			"AudioQueueAllocateBuffer": &a.allocate, "AudioQueueSetProperty": &a.setProperty,
			"AudioQueueEnqueueBuffer": &a.enqueue, "AudioQueueStart": &a.start, "AudioQueueDispose": &a.dispose,
		},
		"CoreAudio": {
			"AudioObjectGetPropertyDataSize": &a.size, "AudioObjectGetPropertyData": &a.get,
		},
		"CoreFoundation": {
			"CFStringCreateWithCString": &a.stringCreate, "CFStringGetLength": &a.stringLength,
			"CFStringGetCString": &a.stringCopy, "CFRelease": &a.release,
		},
	} {
		handle, err := framework(name)
		if err != nil {
			return nil, err
		}
		for symbol, target := range bindings {
			address, err := purego.Dlsym(handle, symbol)
			if err != nil {
				return nil, err
			}
			purego.RegisterFunc(target, address)
		}
	}
	a.inputCallback = purego.NewCallback(inputDone)
	a.outputCallback = purego.NewCallback(outputDone)
	return a, nil
})

const globalScope = 0x676c6f62 // glob

func (a *audioAPI) text(id, key uint32) string {
	var ref uintptr
	size := uint32(unsafe.Sizeof(ref))
	if a.get(id, &property{key, globalScope, 0}, 0, 0, &size, unsafe.Pointer(&ref)) != 0 || ref == 0 {
		return ""
	}
	defer a.release(ref)
	buf := make([]byte, 4*a.stringLength(ref)+1)
	if !a.stringCopy(ref, &buf[0], len(buf), cfUTF8) {
		return ""
	}
	text, _, _ := bytes.Cut(buf, []byte{0})
	return string(text)
}

func devices(kind Kind) ([]Device, error) {
	a, err := loadAudio()
	if err != nil {
		return nil, err
	}
	return a.devices(kind)
}

func (a *audioAPI) devices(kind Kind) ([]Device, error) {
	list := property{0x64657623, globalScope, 0} // dev#
	var size uint32
	if code := a.size(1, &list, 0, 0, &size); code != 0 || size == 0 {
		return nil, audioError("query audio devices", code)
	}
	ids := make([]uint32, size/4)
	if code := a.get(1, &list, 0, 0, &size, unsafe.Pointer(&ids[0])); code != 0 {
		return nil, audioError("list audio devices", code)
	}
	def := property{0x644f7574, globalScope, 0}    // dOut
	streams := property{0x73746d23, 0x6f757470, 0} // stm#, outp
	if kind == Capture {
		def.selector, streams.scope = 0x64496e20, 0x696e7074 // dIn , inpt
	}
	var current uint32
	n := uint32(4)
	a.get(1, &def, 0, 0, &n, unsafe.Pointer(&current))
	var result []Device
	for _, id := range ids[:size/4] {
		if a.size(id, &streams, 0, 0, &n) != 0 || n == 0 {
			continue
		}
		uid := a.text(id, 0x75696420) // uid
		if uid == "" {
			continue
		}
		name := a.text(id, 0x6c6e616d) // lnam
		if name == "" {
			name = uid
		}
		result = append(result, Device{ID: hex.EncodeToString([]byte(uid)), Name: name, Default: id == current})
	}
	return result, nil
}

var microphone = sync.OnceValues(func() (objc.ID, error) {
	handle, err := framework("AVFoundation")
	if err != nil {
		return 0, err
	}
	symbol, err := purego.Dlsym(handle, "AVMediaTypeAudio")
	if err != nil {
		return 0, err
	}
	var media objc.ID
	var copyRef func(*objc.ID, uintptr, uintptr) uintptr
	purego.RegisterLibFunc(&copyRef, purego.RTLD_DEFAULT, "memcpy")
	copyRef(&media, symbol, unsafe.Sizeof(media))
	return media, nil
})

func microphoneAccess(ctx context.Context) error {
	media, err := microphone()
	if err != nil {
		return err
	}
	device := objc.ID(objc.GetClass("AVCaptureDevice"))
	if device == 0 || media == 0 {
		return errors.New("AVFoundation audio capture unavailable")
	}
	granted := make(chan bool, 1)
	runtime.LockOSThread()
	pool := objc.ID(objc.GetClass("NSAutoreleasePool")).Send(objc.RegisterName("new"))
	status := objc.Send[int](device, objc.RegisterName("authorizationStatusForMediaType:"), media)
	if status == 0 {
		block := objc.NewBlock(func(_ objc.Block, allowed bool) { granted <- allowed })
		device.Send(objc.RegisterName("requestAccessForMediaType:completionHandler:"), media, block)
		block.Release()
	} else {
		granted <- status == 3
	}
	pool.Send(objc.RegisterName("drain"))
	runtime.UnlockOSThread()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case ok := <-granted:
		if !ok {
			return errors.New("microphone access denied")
		}
		return ctx.Err()
	}
}
