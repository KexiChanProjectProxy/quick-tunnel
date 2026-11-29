//go:build !linux

package procstat

func rssAndThreads() (rss, threads uint64) { return 0, 0 }
