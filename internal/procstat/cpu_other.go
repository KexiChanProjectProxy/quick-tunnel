//go:build !unix

package procstat

func cpuSeconds() float64 { return 0 }
