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
}

// Register is the body of a REGISTER frame.
type Register struct {
	Proxies []ProxySpec `json:"proxies"`
}

// ProxySpec describes one proxy a client asks the server to expose. The
// zstd settings here are authoritative for every stream of the proxy.
type ProxySpec struct {
	Name       string `json:"name"`
	RemotePort int    `json:"remote_port"`
	Zstd       bool   `json:"zstd,omitempty"`
	ZstdLevel  string `json:"zstd_level,omitempty"`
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
