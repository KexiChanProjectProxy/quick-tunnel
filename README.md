# quick-tunnel

A TCP reverse tunnel in Go. A client inside a private network keeps
connections to a public server. The server listens for each service the
client registers, on an address the server's configuration sets, and
forwards each user connection to that service through the tunnel.

- **Transports**: plain TCP, or an HTTP/1.1 upgrade in the style of
  sing-box's v2ray-httpupgrade, either one optionally inside TLS.
  The upgrade request carries the first handshake message, so it costs
  no extra round trip, and requests for other paths get a 404 or go to a
  fallback site.
- **Security**: Noise_IK on every transport. The client knows the server's
  public key, and the server accepts only listed client keys. A rejected
  client gets no answer at all.
- **Per-connection zstd**: each forwarded connection can be compressed on
  its own, set per proxy. The tunnel connections themselves are not
  compressed.
- **Connection reuse and pre-connection**: a tunnel connection carries one
  user connection at a time, with no multiplexing and no head-of-line
  blocking between users. When a user connection ends, its tunnel
  connection goes back to a pool for the next one. The client keeps a
  number of idle tunnel connections ready at the server, so a new user
  connection starts without a handshake.
- **Multiple paths**: the client can reach the server several ways, for
  example directly and through a CDN, with a pool per path. The server
  places each user connection on the idle tunnel connection with the
  lowest measured round-trip time.
- **Multiple servers**: one client can connect to several servers that
  share a configuration, each with its own session and pools, so every
  server exposes the same proxies and losing one leaves the others working.
- **Metrics on the server only**: the server's Prometheus endpoint covers
  the server and every connected client. Clients report over the control
  connection and listen on no port. The server can also profile clients
  through the tunnel.

- **SOCKS5 on the client side**: a proxy of `type: socks5h` makes the server's service address a SOCKS5 server whose targets the client resolves and connects to,
  so users reach any host of the private network by its internal name.

There is no UDP support.

## Quick start

```sh
go build -o qt ./cmd/qt
./qt genkey   # once for the server, once per client
```

Fill the keys into copies of `examples/server.yaml` and
`examples/client.yaml`. The server lists each client's public key and its
services, each with a name and the address the server listens on for it.
The client names the server's public key and, for each proxy, the service
name and the local address to forward to. The client does not choose the
listen address: a proxy whose name the server does not list is refused.

```sh
./qt server -c server.yaml
./qt client -c client.yaml
```

To connect one client to several servers, give every server the same `noise.private_key` and the same `clients` entry with the same service names, and list them under `servers:` in the client file instead of `paths:`.
Each entry has a `name`, used in the client's logs, and its own `paths`.
The pool and proxy settings apply to each server separately, so `max_conns` and `ensure_idle` count per server.
Each server reports this client under the name it knows the client by.
Its pool and per-proxy figures cover only the connections and streams that server carried,
while the process figures (CPU, memory, Go runtime, zstd codec pools) are the whole client process and are the same on every server.

### SOCKS5

A proxy with `type: socks5h` and no `local` address makes the client a SOCKS5 server (RFC 1928) behind the server's service address:

```yaml
proxies:
  - name: lan
    type: socks5h
    users:
      - {username: alice, password: s3cret}                          # inline
      - {username: bob, password_file: /etc/quick-tunnel/socks-bob}  # or from a file
```

```sh
curl --proxy socks5h://alice:PASSWORD@tunnel.example.com:1080 http://wiki.internal/
```

- Only CONNECT is served; BIND and UDP ASSOCIATE are refused with "command not supported".
  Targets may be IPv4, IPv6 or domain names.
- Domain names are resolved by the client, inside the private network.
  `socks5h://` clients send names;
  `socks5://` clients resolve on the user's side and send addresses, which the client connects to as they are.
- With `users`, the client requires username/password authentication (RFC 1929); without, it requires none and warns at start.
  Each password is written inline as `password` or read from `password_file`, once at start, without its trailing newline.
  Either way, anyone authenticated reaches every host and port the client can reach.
  SOCKS5 sends the credentials in the clear between the user and the server,
  so keep the service address on a private network or loopback when that matters.
- Each name's answer is cached for `dns_cache.ttl` (1m), and "no such host" for `negative_ttl` (5s); timeouts and other failures are not cached.
  Concurrent lookups of one name share one query, and a name none of whose addresses answered is looked up again next time.
- With several addresses, the client tries them in order, and the other address family in parallel after 300 ms (RFC 8305).
- A refused request gets its reply code (host unreachable, connection refused and so on), and the stream ends cleanly, so its work connection is reused.
  Early data sent with the request is passed on.
- `qt_client_local_dial_failures_total{proxy}` counts the targets that could not be resolved or reached.
  Run with `log_level: debug` to log each target.

## How it works

```
user ──TCP──> server:remote_port
                │  claims an idle work connection, sends OPEN
                ▼
        frames  [type][serial][body], one per Noise message
        Noise   Noise_IK_25519_AESGCM_SHA256 (or ChaChaPoly_BLAKE2s)
        transport  tcp | httpupgrade, optionally in TLS
                ▲
client ── one control connection: REGISTER, NEED_CONNS, PING
       ── N work connections per path, parked idle at the server
                │  OPEN → dial the local service → OPEN_ACK → relay
                ▼
          local service
```

- **Handshake.** The first Noise message carries the client's hello: its
  role, its session and the time. The server checks the client's key
  before it answers. A work connection is ready after one round trip. The
  server only uses it once the client's first frame proves the client
  holds the keys, so a replayed handshake message cannot plant a
  connection.
- **Ending a stream.** Each side ends its direction with one terminal
  frame: EOF for a clean end, RST for an abort. Half-close is propagated,
  so HTTP-style request and response traffic works. The connection goes
  back to the pool once each side has sent and received a terminal frame,
  aborted streams included. After an abort, data still in flight is
  discarded within a budget. A peer that exceeds the budget loses the
  connection instead. Every stream frame carries the stream's serial
  number, so a frame can never leak into the next stream unnoticed.
- **zstd.** Each compressed stream uses a pooled encoder and decoder with a
  128 KiB window. The encoder is flushed after every read from the local
  socket, so interactive traffic is not delayed. Each side of a compressed
  stream costs about 1.3 MiB, so compression is off unless a proxy turns it
  on. Turn it on for text-like traffic only.
- **Pool.** The policy follows the session pool of our sing-anytls fork.
  `ensure_idle` keeps idle connections ready, `min_idle` protects some of
  them from `idle_timeout`, and `max_lifetime` with jitter retires old
  ones. Retirement never interrupts a stream. When users wait and no
  connection is idle, the server asks for more with NEED_CONNS.

## Operations

The server's `metrics:` address serves Prometheus metrics at `/metrics` and
`/clients`, a JSON view of each client's pool. Clients serve no metrics.
Each client sends the server a STATS frame on its control connection every
`ping_interval` (`report_stats`, on by default). The server exports these
reports with a `client` label and drops them when the session ends. Servers
that predate STATS do not announce it, and clients then do not send it.

| series | what |
|---|---|
| `process_*`, `go_*` | the server process: CPU, RSS, heap, goroutines, GC |
| `qt_client_process_cpu_seconds_total`, `qt_client_process_resident_memory_bytes`, `qt_client_process_threads` | each client process |
| `qt_client_go_{memory_total,heap_objects,heap_goal,stack}_bytes`, `qt_client_go_goroutines` | each client's Go runtime |
| `qt_client_go_alloc_{bytes,objects}_total`, `qt_client_go_gc_{cycles,cpu_seconds}_total` | allocation and GC rates, counted exactly and with no memory profiling |
| `qt_client_stats_age_seconds`, `qt_client_info{version}`, `qt_server_client_connected` | report freshness, client version, which configured clients are connected |
| `qt_server_work_conns{client,path,ingress,host,state}` | work connections at the server, idle or busy |
| `qt_server_work_conns_accepted_total{client,path,ingress,host}` | work connection churn |
| `qt_client_work_conns{client,path,state}`, `qt_client_dial_failures_total` | each client path's pool as the client sees it, dialing included |
| `qt_server_users_waiting{client}` | user connections waiting for a work connection |
| `qt_server_user_conns{client,proxy,port}`, `qt_server_user_conns_total{...,result}` | user connections per proxy: active, and opened, refused or unplaced |
| `qt_server_proxy_bytes_total{client,proxy,port,dir}` | user bytes per proxy, before compression |
| `qt_zstd_raw_bytes_total`, `qt_zstd_wire_bytes_total` `{client,proxy,level,dir}` | per-proxy zstd, both directions; the ratio is raw over wire |
| `qt_zstd_codec_seconds_total{...,op}`, `qt_client_zstd_codec_seconds_total{client,proxy,op}` | CPU time spent compressing on each side |
| `qt_zstd_encoders{level,state}`, `qt_zstd_decoders{state}`, `qt_client_zstd_*` | codecs active and pooled, about 1.3 MiB each, and how many were built |

`ingress` is the listener's `name`, `tcp/0.0.0.0:7000` by default. `host` is
the Host header of an httpupgrade request, for example the CDN's name, and
is empty for tcp. `dir` is `to_client` or `from_client`. Byte counters
advance as a stream runs, not only when it ends.

```promql
# zstd ratio per proxy and direction
sum by (client, proxy, dir) (rate(qt_zstd_raw_bytes_total[5m]))
  / sum by (client, proxy, dir) (rate(qt_zstd_wire_bytes_total[5m]))
# client CPU, in cores
rate(qt_client_process_cpu_seconds_total[5m])
```

### Pushing to Prometheus

The server can also push the same series to Prometheus with remote write
1.0, for a Prometheus that cannot reach the server. List one or more targets
under `remote_write:` (see `examples/server.yaml`); `metrics:` may stay
empty. Prometheus must run with `--web.enable-remote-write-receiver`, and
the URL is then `http://<prometheus>:9090/api/v1/write`. VictoriaMetrics,
Mimir and Thanos Receive take the same requests.

```yaml
remote_write:
  - url: http://prometheus.internal:9090/api/v1/write
    interval: 15s
    basic_auth: {username: qt, password_file: /etc/quick-tunnel/rw-password}
```

- Every `interval` the server gathers its registry once and sends it,
  stamped with that time. Nothing is buffered: a push that fails after its
  retries (5xx and 429 are retried until the next push is due, other 4xx are
  not) loses that one point, and counters carry on from their total.
- A scrape would add `job` and `instance`; remote write adds them as labels
  instead, `job="quick-tunnel"` and `instance=<host name>` by default. Set
  them, or add others, under `labels:`. A series' own label wins, and an
  empty value leaves the label out.
- When a series goes away, a disconnected client's for example, the next push
  carries a stale marker for it, so it ends at once as it would after a
  scrape. When the server stops, it sends stale markers for every series.
- A push of more than 2000 series is split over several requests.
- `bearer_token_file` and `basic_auth.password_file` are read on every
  request, so they can be rotated in place.

| series | what |
|---|---|
| `qt_remote_write_pushes_total{remote,result}` | pushes, `ok` or `failed` |
| `qt_remote_write_samples_total{remote}` | samples accepted, stale markers included |
| `qt_remote_write_last_success_timestamp_seconds{remote}` | when a push last succeeded |

These series travel in the pushes themselves, so they show failures that
recover. A server whose pushes stop altogether has its series end instead:

```promql
# pushes are failing
increase(qt_remote_write_pushes_total{result="failed"}[5m]) > 0
# a server stopped pushing; one expression per server you expect
absent(qt_remote_write_pushes_total{instance="tunnel-1"})
```

### Profiling

`pprof:` is on by default and serves `/debug/pprof/` for the server process.
It also serves `/clients/<name>/debug/pprof/`, which reaches that client's
profiles through the tunnel. Clients allow this unless `remote_pprof: false`.
Nothing is profiled until a profile is requested. The memory profile keeps
Go's default sampling rate, and block and mutex profiles stay off. Each
request uses one pooled work connection.

```sh
go tool pprof http://127.0.0.1:9100/debug/pprof/heap                         # server heap
go tool pprof -sample_index=alloc_space http://127.0.0.1:9100/clients/office/debug/pprof/allocs
go tool pprof http://127.0.0.1:9100/clients/office/debug/pprof/profile?seconds=30   # client CPU
curl http://127.0.0.1:9100/clients/office/debug/pprof/goroutine?debug=1
```

Keep the metrics address on loopback or a private network.

## Development

```sh
go test -race ./...
go test -run '^$' -bench . ./internal/secure ./internal/compress ./internal/stream
```

The stream tests cover the end-of-stream rules: clean half-close in both
orders, resets from either side or both, a reset after a half-close, the
drain budget, and a stale frame. Each case runs with and without zstd, and
each checks that the connection is reusable afterwards. The end-to-end tests
run a server and a client in one process. They cover reuse, bursts beyond
the pool, HTTP keep-alive, httpupgrade over TLS, a server restart, remote
pprof, and one client serving several servers, one of which stops while
the other keeps serving.
