package proto

// Version is the protocol version carried in every Hello.
const Version = 1

// Connection roles carried in Hello.
const (
	RoleControl = "control"
	RoleWork    = "work"
)

// Hello is the payload of the first Noise handshake message, sent by the
// client. It is encrypted (IK encrypts the first payload under es and ss).
type Hello struct {
	Version int    `json:"v"`
	Role    string `json:"role"`
	// Session is empty on a control connection and is the session the
	// server assigned on a work connection.
	Session string `json:"sid,omitempty"`
	// Path names the client's path the connection was dialed on.
	Path string `json:"path,omitempty"`
	// Time is the client's Unix time, which the server checks against its
	// own clock to bound replays of a recorded first message.
	Time int64 `json:"ts"`
	// PingInterval is how often the client pings idle connections, in
	// milliseconds; only meaningful on a control connection.
	PingInterval int64 `json:"ping_ms,omitempty"`
}

// Welcome is the payload of the second handshake message, sent by the
// server when it accepts the connection.
type Welcome struct {
	Session string `json:"sid,omitempty"`
	// Features lists what the server understands beyond version 1, on a
	// control connection only. Older servers send none.
	Features []string `json:"features,omitempty"`
}

// FeatureStats means the server accepts STATS frames on the control
// connection.
const FeatureStats = "stats"

// HasFeature reports whether w lists f.
func (w Welcome) HasFeature(f string) bool {
	for _, x := range w.Features {
		if x == f {
			return true
		}
	}
	return false
}

// Register is the body of a REGISTER frame.
type Register struct {
	Proxies []ProxySpec `json:"proxies"`
}

// ProxySpec describes one proxy a client asks the server to expose. The
// server looks the name up in its own configuration, which decides the
// address the proxy listens on. The zstd settings here are authoritative for
// every stream of the proxy.
type ProxySpec struct {
	Name      string `json:"name"`
	Zstd      bool   `json:"zstd,omitempty"`
	ZstdLevel string `json:"zstd_level,omitempty"`
}

// RegisterAck is the body of a REGISTER_ACK frame.
type RegisterAck struct {
	Results []RegisterResult `json:"results"`
}

// RegisterResult is the outcome of one ProxySpec.
type RegisterResult struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Listen is the address the server listens on for the proxy, when OK.
	Listen string `json:"listen,omitempty"`
}

// NeedConns asks the client for more work connections: the server has
// Waiting user connections queued and no idle work connection.
type NeedConns struct {
	Waiting int `json:"waiting"`
}

// ReservedPrefix starts the names of internal proxies, which clients may not
// register.
const ReservedPrefix = "$"

// PprofProxy is the internal proxy through which the server reads a
// client's pprof handlers, when the client enables remote_pprof.
const PprofProxy = "$pprof"

// ClientStats is the body of a STATS frame: a snapshot of the client's
// process and pools, which the server exports as metrics. Counters are
// cumulative since the client process started.
type ClientStats struct {
	// Time is the client's Unix time in milliseconds.
	Time int64 `json:"ts"`
	// StartTime is when the client process started, Unix seconds.
	StartTime int64  `json:"start"`
	Version   string `json:"version,omitempty"`

	Process ProcessStats `json:"proc"`
	Zstd    ZstdStats    `json:"zstd"`
	Paths   []PathStats  `json:"paths,omitempty"`
	Proxies []ProxyStats `json:"proxies,omitempty"`
}

// ProcessStats describes a Go process. RSS is zero where it is unknown.
type ProcessStats struct {
	CPUSeconds       float64 `json:"cpu_s"`
	RSSBytes         uint64  `json:"rss"`
	GoTotalBytes     uint64  `json:"go_total"`
	HeapObjectsBytes uint64  `json:"heap_objects"`
	HeapGoalBytes    uint64  `json:"heap_goal"`
	StackBytes       uint64  `json:"stack"`
	Goroutines       uint64  `json:"goroutines"`
	Threads          uint64  `json:"threads,omitempty"`
	AllocBytes       uint64  `json:"alloc_bytes"`
	AllocObjects     uint64  `json:"alloc_objects"`
	GCCycles         uint64  `json:"gc_cycles"`
	GCCPUSeconds     float64 `json:"gc_cpu_s"`
}

// ZstdStats describes the encoders and decoders of a process.
type ZstdStats struct {
	EncodersActive  int64 `json:"enc_active"`
	EncodersIdle    int64 `json:"enc_idle"`
	EncodersCreated int64 `json:"enc_created"`
	DecodersActive  int64 `json:"dec_active"`
	DecodersIdle    int64 `json:"dec_idle"`
	DecodersCreated int64 `json:"dec_created"`
}

// PathStats describes one client path's pool.
type PathStats struct {
	Name         string `json:"name"`
	Total        int    `json:"total"`
	Idle         int    `json:"idle"`
	Dialing      int    `json:"dialing"`
	DialFailures int64  `json:"dial_failures"`
}

// ProxyStats is what the client spent on one proxy's streams.
type ProxyStats struct {
	Name              string  `json:"name"`
	EncodeSeconds     float64 `json:"enc_s,omitempty"`
	DecodeSeconds     float64 `json:"dec_s,omitempty"`
	LocalDialFailures int64   `json:"dial_failures,omitempty"`
}
