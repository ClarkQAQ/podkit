// Command perf compares JIT and interpreter performance on both Linux guest architectures.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

const items = 30000

type sample struct {
	MS                                    float64
	Native, Interpreted, Blocks, Compiled uint64
	CompileMS                             float64
}

type measurements struct {
	Process, PackageQuery, Sort, Gzip sample
	PeakRSSBytes                      uint64
}

type pair struct {
	First            string
	JIT, Interpreter measurements
}

type startup struct {
	ColdMS        float64
	RootSHA256    string
	BusyBoxSHA256 string
	FirstProcess  sample
}

type report struct {
	Guest                             string
	OS, Architecture, GoVersion       string
	Rosetta                           bool
	CPUs, MemoryMiB, Integers         int
	InputSHA256                       string
	JITStartup, InterpreterStartup    startup
	Warmup                            pair
	Pairs                             []pair
	Sort, Gzip, Process, PackageQuery comparison
}

func dataset() ([]byte, []byte) {
	lines := make([][]byte, items)
	for i := range lines {
		lines[i] = fmt.Appendf(nil, "%05d\n", items-i)
	}
	want := bytes.Join(lines, nil)
	r := rand.New(rand.NewPCG(42, 19))
	r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
	return bytes.Join(lines, nil), want
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func runCommand(ctx context.Context, k *linux.Kernel, path string, args []string, input []byte) (sample, []byte, error) {
	before := k.Stats()
	begin := time.Now()
	p, err := k.Spawn(ctx, linux.Command{Path: path, Args: args})
	if err != nil {
		return sample{}, nil, err
	}
	defer p.Close()
	if len(input) > 0 {
		if _, err = p.Stdin.Write(input); err != nil {
			return sample{}, nil, err
		}
	}
	if err = p.Stdin.Close(); err != nil {
		return sample{}, nil, err
	}
	out, err := io.ReadAll(p.Stdout)
	if err != nil {
		return sample{}, nil, err
	}
	stderr, err := io.ReadAll(p.Stderr)
	if err != nil {
		return sample{}, nil, err
	}
	status, err := p.Wait()
	elapsed := time.Since(begin)
	if err != nil || status.ExitCode != 0 || status.Signal != 0 {
		return sample{}, nil, fmt.Errorf("%s %v: exit %+v: %v %s", path, args, status, err, stderr)
	}
	after := k.Stats()
	return sample{
		MS: float64(elapsed) / 1e6, Native: after.Native - before.Native, Interpreted: after.Interpreted - before.Interpreted,
		Blocks: after.Blocks - before.Blocks, Compiled: after.Compiled - before.Compiled, CompileMS: float64(after.CompileNanos-before.CompileNanos) / 1e6,
	}, out, nil
}

func measure(ctx context.Context, k *linux.Kernel, input, want []byte) (measurements, error) {
	var m measurements
	var err error
	var out []byte
	m.Process, _, err = runCommand(ctx, k, "/bin/busybox", []string{"true"}, nil)
	if err != nil {
		return m, err
	}
	m.PackageQuery, out, err = runCommand(ctx, k, "/sbin/apk", []string{"info", "-e", "busybox"}, nil)
	if err != nil {
		return m, err
	}
	if !bytes.Equal(out, []byte("busybox\n")) {
		return m, fmt.Errorf("unexpected apk output: %q", out)
	}
	m.Sort, out, err = runCommand(ctx, k, "/bin/busybox", []string{"sort", "-r"}, input)
	if err != nil {
		return m, err
	}
	if !bytes.Equal(out, want) {
		return m, fmt.Errorf("sort output differs: %d bytes, sha256=%s", len(out), digest(out))
	}
	compress, data, err := runCommand(ctx, k, "/bin/busybox", []string{"gzip", "-c"}, input)
	if err != nil {
		return m, err
	}
	decompress, out, err := runCommand(ctx, k, "/bin/busybox", []string{"gzip", "-dc"}, data)
	if err != nil {
		return m, err
	}
	m.Gzip = sample{
		MS:          compress.MS + decompress.MS,
		Native:      compress.Native + decompress.Native,
		Interpreted: compress.Interpreted + decompress.Interpreted,
		Blocks:      compress.Blocks + decompress.Blocks,
		Compiled:    compress.Compiled + decompress.Compiled,
		CompileMS:   compress.CompileMS + decompress.CompileMS,
	}
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b || !bytes.Equal(out, input) {
		return m, fmt.Errorf("invalid gzip round trip")
	}
	m.PeakRSSBytes = peakRSS()
	return m, nil
}

func worker(guest string, interpreter bool) error {
	ctx := context.Background()
	root, err := testguest.ReaderFor(guest)
	if err != nil {
		return err
	}
	var start startup
	t := time.Now()
	fs, err := vfs.Load(root)
	if err != nil {
		return err
	}
	k, err := linux.New(ctx, fs, linux.Options{Platform: "linux/" + guest, CPUs: 1, MemoryMiB: 256, Interpret: interpreter})
	if err != nil {
		return err
	}
	defer k.Close()
	start.ColdMS = float64(time.Since(t)) / 1e6
	start.FirstProcess, _, err = runCommand(ctx, k, "/bin/busybox", []string{"true"}, nil)
	if err != nil {
		return err
	}
	binary, err := fs.ReadFile("/bin/busybox")
	if err != nil {
		return err
	}
	start.BusyBoxSHA256 = digest(binary)
	start.RootSHA256 = testguest.SHA256
	if guest == "amd64" {
		start.RootSHA256 = testguest.SHA256AMD64
	}
	out := json.NewEncoder(os.Stdout)
	if err = out.Encode(start); err != nil {
		return err
	}
	input, want := dataset()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		m, err := measure(ctx, k, input, want)
		if err != nil {
			return err
		}
		if err = out.Encode(m); err != nil {
			return err
		}
	}
	return in.Err()
}

type process struct {
	command *exec.Cmd
	request io.WriteCloser
	reply   *json.Decoder
}

func launch(guest, mode string, info *startup) (*process, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, "-worker="+mode, "-guest="+guest)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{cmd, in, json.NewDecoder(out)}
	if err = p.reply.Decode(info); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (p *process) close() {
	p.request.Close()
	p.command.Wait()
}

func (p *process) measure(m *measurements) error {
	if _, err := io.WriteString(p.request, "run\n"); err != nil {
		return err
	}
	return p.reply.Decode(m)
}

func compare(guest string, n int) error {
	input, _ := dataset()
	r := report{Guest: guest, OS: runtime.GOOS, Architecture: runtime.GOARCH, GoVersion: runtime.Version(), Rosetta: translated(), CPUs: 1, MemoryMiB: 256, Integers: items, InputSHA256: digest(input)}
	jit, err := launch(guest, "jit", &r.JITStartup)
	if err != nil {
		return err
	}
	defer jit.close()
	interp, err := launch(guest, "interpreter", &r.InterpreterStartup)
	if err != nil {
		return err
	}
	defer interp.close()
	if r.JITStartup.BusyBoxSHA256 != r.InterpreterStartup.BusyBoxSHA256 || r.JITStartup.RootSHA256 != r.InterpreterStartup.RootSHA256 {
		return fmt.Errorf("guest binary mismatch")
	}
	for i := -1; i < n; i++ {
		var p pair
		if i%2 == 0 {
			p.First = "jit"
			if err = jit.measure(&p.JIT); err != nil {
				return err
			}
			if err = interp.measure(&p.Interpreter); err != nil {
				return err
			}
		} else {
			p.First = "interpreter"
			if err = interp.measure(&p.Interpreter); err != nil {
				return err
			}
			if err = jit.measure(&p.JIT); err != nil {
				return err
			}
		}
		fmt.Fprintf(os.Stderr, "pair %d  sort %.2fx  gzip %.2fx\n", i+1, p.Interpreter.Sort.MS/p.JIT.Sort.MS, p.Interpreter.Gzip.MS/p.JIT.Gzip.MS)
		if p.JIT.Sort.Blocks == 0 || p.JIT.Gzip.Blocks == 0 || p.Interpreter.Gzip.Native != 0 || p.Interpreter.Sort.Native != 0 {
			return fmt.Errorf("unexpected execution mode")
		}
		if i < 0 {
			r.Warmup = p
		} else {
			r.Pairs = append(r.Pairs, p)
		}
	}
	r.Sort = statistics(r.Pairs, func(m measurements) float64 { return m.Sort.MS })
	r.Gzip = statistics(r.Pairs, func(m measurements) float64 { return m.Gzip.MS })
	r.Process = statistics(r.Pairs, func(m measurements) float64 { return m.Process.MS })
	r.PackageQuery = statistics(r.Pairs, func(m measurements) float64 { return m.PackageQuery.MS })
	jsonWriter := json.NewEncoder(os.Stdout)
	jsonWriter.SetIndent("", "  ")
	if err = jsonWriter.Encode(r); err != nil {
		return err
	}
	for _, metric := range []comparison{r.Sort, r.Gzip} {
		if n >= 16 && (metric.Speedup < 1.5 || metric.CI95[0] <= 1) {
			return fmt.Errorf("performance target missed")
		}
	}
	return nil
}

type comparison struct {
	InterpreterMS, JITMS, Speedup float64
	CI95                          [2]float64
}

func median(xs []float64) float64 {
	slices.Sort(xs)
	n := len(xs)
	return (xs[(n-1)/2] + xs[n/2]) / 2
}

func statistics(pairs []pair, metric func(measurements) float64) comparison {
	n := len(pairs)
	a, b := make([]float64, n), make([]float64, n)
	for i, p := range pairs {
		a[i], b[i] = metric(p.Interpreter), metric(p.JIT)
	}
	res := comparison{InterpreterMS: median(a), JITMS: median(b)}
	res.Speedup = res.InterpreterMS / res.JITMS
	seed := uint32(19)
	estimates := make([]float64, 10000)
	for i := range estimates {
		for j := range pairs {
			seed = seed*1664525 + 1013904223
			p := pairs[uint64(seed)*uint64(n)>>32]
			a[j], b[j] = metric(p.Interpreter), metric(p.JIT)
		}
		estimates[i] = median(a) / median(b)
	}
	slices.Sort(estimates)
	res.CI95 = [2]float64{estimates[249], estimates[9749]}
	return res
}

func main() {
	pairs := flag.Int("pairs", 16, "number of alternating measurement pairs")
	guest := flag.String("guest", "arm64", "Linux guest architecture (arm64 or amd64)")
	mode := flag.String("worker", "", "internal benchmark worker")
	flag.Parse()
	var err error
	switch *mode {
	case "":
		if *guest != "arm64" && *guest != "amd64" {
			err = fmt.Errorf("unknown guest %q", *guest)
		} else if *pairs < 1 {
			err = fmt.Errorf("pairs must be positive")
		} else {
			err = compare(*guest, *pairs)
		}
	case "jit", "interpreter":
		err = worker(*guest, *mode == "interpreter")
	default:
		err = fmt.Errorf("unknown worker %q", *mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
