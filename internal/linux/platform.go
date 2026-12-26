package linux

const (
	kernelRelease = "7.3.0"
	kernelBuild   = "#1 SMP"
	perLinux32    = 8
)

func (t *task) isX86() bool { return t.Platform == "linux/amd64" }
func (t *task) machineName() string {
	if t.isX86() {
		if uint8(t.Personality) == perLinux32 {
			return "i686"
		}
		return "x86_64"
	}
	return "aarch64"
}
