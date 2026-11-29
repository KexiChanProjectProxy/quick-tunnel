# quick-tunnel

A TCP reverse tunnel in Go. A client inside a private network keeps
connections to a public server. The server listens on a port for each
service the client registers, and forwards each user connection to that
service through the tunnel.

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
- **Remote pprof**: a client that enables it can be profiled from the
  server's admin endpoint.

There is no UDP support.

## Quick start

```sh
go build -o qt ./cmd/qt
./qt genkey   # once for the server, once per client
```

Fill the keys into copies of `examples/server.yaml` and
`examples/client.yaml`. The server lists each client's public key and the
ports it may use. The client names the server's public key.

```sh
./qt server -c server.yaml
./qt client -c client.yaml
```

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

`metrics:` serves Prometheus metrics at `/metrics`. On the server it also
serves `/clients`, a JSON view of each client's pool. With `pprof: true`,
`/debug/pprof/` profiles the process itself. On the server, the same
setting also serves `/clients/<name>/debug/pprof/`, which reaches that
client's profiles through the tunnel. This works only for clients with
`remote_pprof: true`. Each request uses one pooled work connection.

```sh
go tool pprof http://127.0.0.1:9100/clients/office/debug/pprof/heap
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
the pool, HTTP keep-alive, httpupgrade over TLS, a server restart and remote
pprof.
