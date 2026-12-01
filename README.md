# TTP — Tiny TLS Proxy

An event-driven, non-blocking, TLS-terminating TCP proxy written in C11 using POSIX sockets, Linux `epoll`, and OpenSSL 3.x.

## What TTP Is (and Is Not)

- **What it is**: A lightweight, resource-bounded TLS-terminating TCP proxy (`Client <--TLS--> TTP <--TCP--> Upstream`) with IPv4/IPv6 support, bounded ring-buffer backpressure, half-close propagation, pre-handshake connection rate limiting, optional mTLS, SNI certificate selection, ALPN, bandwidth throttling, and `SIGHUP` certificate reload.
- **What it is not**: An HTTP-aware L7 router/load-balancer, nor a full service-mesh control plane. It forwards raw TCP byte streams after terminating TLS.

## Architecture

```
Client (TLS 1.2/1.3)
  │
  ▼
[Listener: epoll + SO_REUSEPORT]
  │  ├─ Pre-handshake per-IP rate limiter (bounded open-addressed table)
  │  └─ Active connection cap
  ▼
[Per-Connection State Machine]
  │  1. CONN_TLS_HANDSHAKE    (bounded deadline, SNI, ALPN, optional mTLS)
  │  2. CONN_UPSTREAM_CONNECT (non-blocking TCP connect + deadline)
  │  3. CONN_FORWARDING       (c2u / u2c bounded ring buffers, WANT_READ/WANT_WRITE)
  │  4. CONN_SHUTTING_DOWN    (close_notify / SHUT_WR half-close + linger timeout)
  ▼
Upstream TCP Backend
```

## Prerequisites

- GCC or Clang with C11 support
- OpenSSL development headers (`libssl-dev`)
- GNU Make
- Python 3 + `curl` + `openssl` CLI (for integration tests)
- Go (optional, for `go-client`)

## Building

```bash
make server          # Build ttp_server
make client          # Build ssl_client (C test client)
make all             # Build server, C client, and Go client
make asan            # Build with AddressSanitizer + UndefinedBehaviorSanitizer
```

## Testing

```bash
make test-unit                   # C unit tests (config, ring buffer, IP extraction, rate limiter, logger)
make test-fuzz                   # Config parser fuzz smoke test (500 malformed/random inputs)
python3 tests/test_integration.py # End-to-end tests (curl, 100MB download, half-close, IPv6, SNI, mTLS, SIGHUP, bandwidth, concurrency)
./run_tests.sh                   # Run full build + unit + fuzz + integration suite
```

## Certificates

Generate a self-signed test certificate with SANs (kept outside Git):

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/server.key -out certs/server.crt -days 30 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

## Usage & Configuration

Run with CLI flags:

```bash
./ttp_server -l 0.0.0.0:8443 -u 127.0.0.1:9000 -C certs/server.crt -K certs/server.key
```

Or with a `key = value` configuration file (`-c ttp.conf`):

```ini
listen_host = ::
listen_port = 8443
upstream_host = 127.0.0.1
upstream_port = 9000

cert_file = /etc/ttp/server.crt
key_file = /etc/ttp/server.key
# Optional mTLS
# ca_file = /etc/ttp/ca.crt
# require_client_cert = true
# Optional SNI (hostname,cert_path,key_path)
# sni = api.example.com,/etc/ttp/api.crt,/etc/ttp/api.key
# alpn = http/1.1

min_tls_version = 1.2
max_connections = 1024
handshake_timeout_ms = 10000
connect_timeout_ms = 5000
idle_timeout_ms = 60000
linger_timeout_ms = 5000

rate_limit_max = 100
rate_limit_window_sec = 60
bandwidth_bps = 0

workers = 1
buffer_size = 32768
log_level = info
# run_user = nobody
# run_group = nogroup
```

### Signals

- `SIGINT` / `SIGTERM`: Graceful shutdown (closes listeners, drains connections, logs counters).
- `SIGHUP`: Reloads TLS certificates and SNI contexts without dropping established connections.

## Resource Limits & Security

- **TLS**: Enforces TLS 1.2+ (`min_tls_version = 1.2` or `1.3`), modern AEAD ciphers, no compression, and zero payload logging.
- **Memory**: Each connection allocates two fixed-size ring buffers (`2 * buffer_size`, default 64 KiB/conn). The pre-handshake rate limiter uses a fixed 4096-slot table with window expiration and LRU eviction.
- **Known Limitations**: Linux `epoll` is used for the event loop (`src/event_epoll.c`). `mTLS` and SNI reloading are supported on `SIGHUP`, while changing `listen_port` or `workers` requires a restart.

## License

MIT License — Copyright (c) 2025-2026 Kidus Alemayehu.
