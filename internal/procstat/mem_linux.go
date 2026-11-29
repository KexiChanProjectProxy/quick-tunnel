package procstat

import (
	"bytes"
	"os"
	"strconv"
)

// rssAndThreads reads VmRSS and Threads from /proc/self/status.
func rssAndThreads() (rss, threads uint64) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for line := range bytes.SplitSeq(b, []byte("\n")) {
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		fields := bytes.Fields(v)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(string(fields[0]), 10, 64)
		if err != nil {
			continue
		}
		switch string(k) {
		case "VmRSS":
			rss = n << 10 // kB
		case "Threads":
			threads = n
		}
	}
	return rss, threads
}
