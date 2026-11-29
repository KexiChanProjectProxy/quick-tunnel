package procstat

import (
	"runtime"
	"testing"
)

func TestRead(t *testing.T) {
	st := Read()
	if st.Goroutines == 0 || st.GoTotalBytes == 0 || st.AllocBytes == 0 || st.HeapGoalBytes == 0 {
		t.Fatalf("runtime figures missing: %+v", st)
	}
	if runtime.GOOS == "linux" && (st.RSSBytes == 0 || st.Threads == 0) {
		t.Fatalf("no RSS on linux: %+v", st)
	}
	before := st.AllocBytes
	sink := make([][]byte, 0, 64)
	for range 64 {
		sink = append(sink, make([]byte, 64<<10))
	}
	_ = sink
	if after := Read().AllocBytes; after <= before {
		t.Fatalf("allocated bytes did not grow: %d -> %d", before, after)
	}
}
