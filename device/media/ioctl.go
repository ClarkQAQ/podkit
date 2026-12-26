package media

import (
	"context"
	"encoding/binary"
	"syscall"

	"github.com/ClarkQAQ/podkit/device"
)

var le = binary.LittleEndian

func (s *stream) Ioctl(_ context.Context, m device.Memory, req, arg uint64) (int64, error) {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, syscall.ENODEV
	}
	if s.kind == camera {
		return s.video(m, req, arg)
	}
	return s.alsa(m, req, arg)
}
func (s *stream) video(m device.Memory, req, arg uint64) (int64, error) {
	b := make([]byte, (req>>16)&0x3fff)
	if req>>30&1 != 0 && !m.Read(arg, b) {
		return 0, syscall.EFAULT
	}
	switch req {
	case 0x80685600: // VIDIOC_QUERYCAP
		copy(b, "podkit")
		copy(b[16:], "Host camera")
		copy(b[48:], "platform:podkit")
		le.PutUint32(b[80:], 0x060000)
		le.PutUint32(b[84:], 0x81000001)
		le.PutUint32(b[88:], 0x01000001)
	case 0xc0405602: // ENUM_FMT
		i := le.Uint32(b)
		if i >= 3 {
			return 0, syscall.EINVAL
		}
		copy(b[12:], []string{"NV12", "YUYV", "I420"}[i])
		le.PutUint32(b[44:], []uint32{nv12, yuyv, i420}[i])
	case 0xc0d05604, 0xc0d05605, 0xc0d05640: // G_FMT / S_FMT / TRY_FMT
		w, h, c := s.width, s.height, s.code
		if req != 0xc0d05604 {
			w, h, c = le.Uint32(b[8:]), le.Uint32(b[12:]), le.Uint32(b[16:])
			if w == 0 || h == 0 || w%2 != 0 || h%2 != 0 || uint64(w)*uint64(h) > 0x7fffffff {
				return 0, syscall.EINVAL
			}
			if c != nv12 && c != i420 && c != yuyv {
				c = nv12
			}
			if req == 0xc0d05605 {
				s.width, s.height, s.code = w, h, c
			}
		}
		stride, size := w, w*h*3/2
		if c == yuyv {
			stride, size = w*2, w*h*2
		}
		for i, v := range []uint32{w, h, c, 1, stride, size, 8} {
			le.PutUint32(b[8+i*4:], v)
		}
	case 0xc0cc5615, 0xc0cc5616: // G_PARM / S_PARM
		if req == 0xc0cc5616 && le.Uint32(b[12:]) > 0 && le.Uint32(b[16:]) > 0 {
			s.scale, s.rate = le.Uint32(b[12:]), le.Uint32(b[16:])
		}
		le.PutUint32(b[4:], 0x1000)
		le.PutUint32(b[12:], s.scale)
		le.PutUint32(b[16:], s.rate)
	case 0x40045612, 0x40045613: // STREAMON / OFF
		if s.d.cam != nil {
			s.d.cam.cancel()
			s.d.cam = nil
		}
		if req == 0x40045612 {
			s.start()
		}
	default:
		return 0, syscall.ENOTTY
	}
	if req>>30&2 != 0 && !m.Write(arg, b) {
		return 0, syscall.EFAULT
	}
	return 0, nil
}
