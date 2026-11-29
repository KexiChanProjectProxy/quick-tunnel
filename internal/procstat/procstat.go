// Package procstat samples the resource use of this process cheaply: CPU
// time from the kernel and memory and scheduler figures from
// runtime/metrics, which does not stop the world. It does not touch the
// profiling rates.
package procstat

import (
	"runtime/metrics"
	"time"

	"github.com/KexiChanProjectProxy/quick-tunnel/internal/proto"
)

// StartTime approximates when the process started: when this package was
// initialised.
var StartTime = time.Now()

var sampleNames = []string{
	"/memory/classes/total:bytes",
	"/memory/classes/heap/objects:bytes",
	"/gc/heap/goal:bytes",
	"/memory/classes/heap/stacks:bytes",
	"/sched/goroutines:goroutines",
	"/gc/heap/allocs:bytes",
	"/gc/heap/allocs:objects",
	"/gc/cycles/total:gc-cycles",
	"/cpu/classes/gc/total:cpu-seconds",
}

// Read samples the process.
func Read() proto.ProcessStats {
	samples := make([]metrics.Sample, len(sampleNames))
	for i, n := range sampleNames {
		samples[i].Name = n
	}
	metrics.Read(samples)
	u := func(i int) uint64 {
		if samples[i].Value.Kind() == metrics.KindUint64 {
			return samples[i].Value.Uint64()
		}
		return 0
	}
	f := func(i int) float64 {
		if samples[i].Value.Kind() == metrics.KindFloat64 {
			return samples[i].Value.Float64()
		}
		return 0
	}
	st := proto.ProcessStats{
		GoTotalBytes:     u(0),
		HeapObjectsBytes: u(1),
		HeapGoalBytes:    u(2),
		StackBytes:       u(3),
		Goroutines:       u(4),
		AllocBytes:       u(5),
		AllocObjects:     u(6),
		GCCycles:         u(7),
		GCCPUSeconds:     f(8),
	}
	st.CPUSeconds = cpuSeconds()
	st.RSSBytes, st.Threads = rssAndThreads()
	return st
}
