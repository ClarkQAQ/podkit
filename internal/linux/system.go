package linux

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

// Keep /proc accounting in the same units as the loader's AT_CLKTCK.
const clockTick = time.Second / 100

type cpuUsage struct {
	Busy    []time.Duration
	Load    [3]float64
	Sampled time.Duration
}

func (k *Kernel) taskCounts() (running, live int) {
	for _, t := range k.tasks {
		if t.Exited {
			continue
		}
		live++
		if !t.Stopped && !t.waiting && t.VForkChild == 0 {
			running++
		}
	}
	return
}

func (t *task) processor() int {
	cpu := (max(1, t.ID) - 1) % t.CPUs
	if t.Affinity != nil {
		for range t.CPUs {
			if t.Affinity[cpu/8]&(1<<(cpu%8)) != 0 {
				break
			}
			cpu = (cpu + 1) % t.CPUs
		}
	}
	return cpu
}

// Guest execution is serialized. Charge each scheduled slice to one virtual
// CPU, excluding the time the scheduler spends waiting for work.
func (k *Kernel) accountCPU(t *task, begin, end time.Time) {
	elapsed := end.Sub(begin)
	t.CPUTime += elapsed
	k.usage.Busy[t.processor()] += elapsed
	if leader := k.tasks[t.Group]; t.Exited && leader != nil && leader != t {
		leader.ExitedCPU += elapsed
	}
	uptime := end.Sub(k.started)
	if delta := uptime - k.usage.Sampled; delta >= 5*time.Second {
		running, _ := k.taskCounts()
		for i, window := range [...]float64{60, 300, 900} {
			k.usage.Load[i] += (float64(running) - k.usage.Load[i]) * (1 - math.Exp(-delta.Seconds()/window))
		}
		k.usage.Sampled = uptime
	}
}

func (t *task) netStatistic(name string) []byte {
	iface, counter, ok := strings.Cut(name, "/statistics/")
	if !ok {
		return nil
	}
	g, err := t.internet()
	if err != nil {
		return nil
	}
	for _, nic := range g.NICInfo() {
		if nic.Name != iface {
			continue
		}
		switch counter {
		case "rx_bytes":
			return fmt.Appendf(nil, "%d\n", nic.Stats.Rx.Bytes.Value())
		case "tx_bytes":
			return fmt.Appendf(nil, "%d\n", nic.Stats.Tx.Bytes.Value())
		}
	}
	return nil
}

func (k *Kernel) procStat() []byte {
	uptime := time.Since(k.started)
	var user, idle int64
	for _, busy := range k.usage.Busy {
		user += int64(busy / clockTick)
		idle += int64((uptime - busy) / clockTick)
	}
	b := fmt.Appendf(nil, "cpu  %d 0 0 %d 0 0 0 0 0 0\n", user, idle)
	for i, busy := range k.usage.Busy {
		b = fmt.Appendf(b, "cpu%d %d 0 0 %d 0 0 0 0 0 0\n", i, busy/clockTick, (uptime-busy)/clockTick)
	}
	running, _ := k.taskCounts()
	return fmt.Appendf(b, "btime %d\nprocesses %d\nprocs_running %d\nprocs_blocked 0\n", k.started.Unix(), k.next, running)
}

func (t *task) procMemInfo() []byte {
	// Shared mappings, forked pages and threads can refer to the same bytes.
	resident := make(map[*[memory.PageSize]byte]struct{})
	for s := range t.addressSpaces() {
		for _, page := range s.AllPages {
			if page.Data != nil {
				resident[page.Data] = struct{}{}
			}
		}
	}
	total := t.MemoryMiB * 1024
	free := max(0, total-len(resident)*(memory.PageSize/1024))
	return fmt.Appendf(nil, "MemTotal: %d kB\nMemFree: %d kB\nMemAvailable: %d kB\nBuffers: 0 kB\nCached: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n", total, free, free)
}
