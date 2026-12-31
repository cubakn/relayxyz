# relayxyz

Lightweight, short note, Nostr relay in Rust.

![relayxyz](docs/relay-xyz.png)

## Features

- **NIP-42 auth + whitelist.** Opt-in. Clients prove identity, relay checks pubkey against a whitelist managed via admin API. Wire it to payments, invites, whatever
- **Short notes.** Kind 1 capped at 280 graphemes. This is a relay for X/Twitter-length posts, not longform content
- **Opinionated policy.** Small kind allowlist, layered rate limiting (per IP, per connection, per sender), future timestamp rejection. The defaults are the product
- **Single binary.** [redb](https://github.com/cberner/redb) storage, about 3,500 lines of Rust

## Supported NIPs

[01](https://github.com/nostr-protocol/nips/blob/master/01.md), [02](https://github.com/nostr-protocol/nips/blob/master/02.md), [04](https://github.com/nostr-protocol/nips/blob/master/04.md), [09](https://github.com/nostr-protocol/nips/blob/master/09.md), [11](https://github.com/nostr-protocol/nips/blob/master/11.md), [18](https://github.com/nostr-protocol/nips/blob/master/18.md), [22](https://github.com/nostr-protocol/nips/blob/master/22.md), [25](https://github.com/nostr-protocol/nips/blob/master/25.md), [42](https://github.com/nostr-protocol/nips/blob/master/42.md), [51](https://github.com/nostr-protocol/nips/blob/master/51.md), [65](https://github.com/nostr-protocol/nips/blob/master/65.md), [70](https://github.com/nostr-protocol/nips/blob/master/70.md)

## Quick start

No code to write. Copy the example env file, fill in your details, and run:

```bash
cp .env.example .env
# edit .env with your relay name, description, pubkey, etc.
cargo run --release
```

Every setting has a sensible default. The only file you need to touch is `.env`. Listens on `0.0.0.0:7777` by default.

## How it works

Open writes by default. Set `RELAY_REQUIRE_AUTH=true` to make it invite-only: clients must pass NIP-42 auth on connect, and their pubkey must be whitelisted via the admin API to publish. Reads are open, except DMs and gift wraps (kinds 4 and 1059): when `RELAY_URL` is set, those are served only to their author or a p-tagged recipient who has authenticated. Without `RELAY_URL` nobody can authenticate, so they stay readable by anyone.

Here's how it works end-to-end, using [yggr.xyz](https://yggr.xyz) and [Damus](https://damus.io) as examples:

```
yggr.xyz ── POST /admin/pubkey ──→ relay
                                     │
                                pubkey whitelisted
                                     │
─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
Damus connects via WebSocket
                                     │
Damus ←─── AUTH challenge ────── relay
Damus ──── AUTH (kind 22242) ──→ relay
                                     │
                                pubkey authenticated
                                     │
─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
Damus can now publish
                                     │
Damus ──── EVENT ────────────→ relay
                                     │
                           authenticated? ✓
                           whitelisted?   ✓
                           valid?         ✓
                                     │
                                store + broadcast
```

## Configuration

Environment variables, loaded from `.env` via [dotenvy](https://github.com/allan2/dotenvy).

**Identity (NIP-11):**

| Variable | Default | Description |
|----------|---------|-------------|
| `RELAY_NAME` | `relayxyz` | Relay name |
| `RELAY_DESCRIPTION` | `A private Nostr relay` | Relay description |
| `RELAY_PUBKEY` | *(omitted)* | Operator's Nostr pubkey, 64-char hex |
| `RELAY_CONTACT` | *(omitted)* | Operator contact info |
| `RELAY_ICON_URL` | `http://localhost:7777/public/logo` | Relay icon URL |

**Network & Storage:**

| Variable | Default | Description |
|----------|---------|-------------|
| `RELAY_BIND` | `0.0.0.0:7777` | Listen address |
| `RELAY_DB_PATH` | `relay.redb` | redb file path |
| `RELAY_REAL_IP_HEADER` | *(unset: socket address)* | Header holding the real client IP when behind a reverse proxy, e.g. `X-Forwarded-For` or `CF-Connecting-IP`. See [Running behind a proxy](#running-behind-a-proxy) |

**Authentication & Policy:**

| Variable | Default | Description |
|----------|---------|-------------|
| `RELAY_REQUIRE_AUTH` | `false` | Require NIP-42 authentication + whitelist before publishing |
| `RELAY_URL` | *(none)* | Public-facing URL, e.g. `wss://relay.example.com` (required when auth is enabled). Must match the URL clients connect to |
| `RELAY_ADMIN_KEY` | *(none)* | Bearer token for admin API (required when auth is enabled) |
| `RELAY_ALLOWED_KINDS` | `0,1,3,4,5,6,7,16,1111,9735,10000,10001,10002` | Comma-separated event kinds |
| `RELAY_MAX_CONTENT_GRAPHEMES` | `280` | Text note and repost content limit. Valid `nostr:` links are not counted. Notes are also capped at 8 KB |
| `RELAY_PAYMENTS_URL` | *(omitted)* | URL where users can pay for relay access (NIP-11) |
| `RELAY_ADMISSION_FEE_MSATS` | *(omitted)* | One-time admission fee in millisatoshis (NIP-11) |

**Operational Limits:**

| Variable | Default | Description |
|----------|---------|-------------|
| `RELAY_MAX_SUBSCRIPTIONS` | `20` | Per-connection subscription cap |
| `RELAY_MAX_MESSAGE_LENGTH` | `524288` | WebSocket max message size (512 KB fits follow lists of ~5,000+ follows) |
| `RELAY_DEFAULT_QUERY_LIMIT` | `500` | Events per filter when the client sets no limit, and the max a client limit is clamped to |
| `RELAY_ABUSE_STRIKE_LIMIT` | `10` | Rate limit violations before disconnect + suspension |
| `RELAY_ABUSE_STRIKE_WINDOW_SECS` | `60` | Rolling window for counting strikes |
| `RELAY_ABUSE_SUSPEND_SECS` | `300` | How long a suspended sender is blocked |

**Rate Limits:**

Every limit is a token bucket: a sender can spend up to the burst at once, and the bucket refills continuously at the sustained rate. Set any of these to `0` to disable that limit.

| Variable | Default | Keyed by | Description |
|----------|---------|----------|-------------|
| `RELAY_MAX_CONNECTIONS_PER_IP` | `20` | IP | Concurrent WebSocket connections. Over the cap, the upgrade gets HTTP `429` |
| `RELAY_CONNECTIONS_PER_MINUTE` | `30` | IP | New WebSocket connections per minute (HTTP `429` with `Retry-After`) |
| `RELAY_MESSAGES_PER_SECOND` | `10` | connection | Messages of any type, with a burst of 5 seconds' worth (50) since clients send many REQs on connect |
| `RELAY_EVENT_BURST` | `20` | sender | Events that can be published back-to-back |
| `RELAY_EVENTS_PER_MINUTE` | `20` | sender | Sustained event rate once the burst is spent (one every 3s) |
| `RELAY_EVENTS_PER_DAY` | `1000` | sender | Daily event cap |

The **sender** is the authenticated pubkey when `RELAY_REQUIRE_AUTH=true`, and the client IP when it's off (keys are free in open mode, so a per-pubkey limit would be meaningless). IPv6 clients are grouped by `/64`.

Rejections tell the client how long to wait: `["OK", <id>, false, "rate-limited: slow down, retry in 3s"]` for events, `["CLOSED", <sub_id>, "rate-limited: ..."]` for subscriptions, and a `NOTICE` for anything else. Every rejection is a strike; `RELAY_ABUSE_STRIKE_LIMIT` strikes within the window disconnects the socket, and write-limit strikes also suspend the sender for `RELAY_ABUSE_SUSPEND_SECS`.

Once a minute, if anything was rejected, the relay logs one summary line, e.g. `rate-limit (60s): events=12 (by ip), messages=0, connections=3`. IP addresses are kept in memory only and never logged or stored.

## Admin API

`/admin/pubkey` with bearer token auth. Method determines action.

### Add a pubkey

```bash
curl -s -X POST http://localhost:7777/admin/pubkey \
  -H "Authorization: Bearer $RELAY_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"pubkey":"<64-char hex pubkey>"}' | jq
```

### Remove a pubkey

```bash
curl -s -X DELETE http://localhost:7777/admin/pubkey \
  -H "Authorization: Bearer $RELAY_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"pubkey":"<64-char hex pubkey>"}' | jq
```

### Database snapshot

```bash
curl -s http://localhost:7777/admin/snapshot \
  -H "Authorization: Bearer $RELAY_ADMIN_KEY" | jq
```

Returns a JSON audit snapshot of the relay database:

| Field | Description |
|-------|-------------|
| `whitelisted_pubkeys` | All pubkeys in the allow list |
| `unique_authors` | All pubkeys that have published events |
| `total_events` | Total stored event count |
| `counts_by_kind` | Event count per kind (e.g. `{"0": 5, "1": 800}`) |
| `kind_0_profiles` | All kind 0 (metadata) events |
| `kind_1_events` | All kind 1 (text note) events |
| `kind_5_deletions` | All kind 5 (deletion) events |
| `abuse` | Active abuse records: `key_type` (`pubkey` or `ip`), `id`, violations, suspended, suspend_remaining_secs. For IPs, `id` is a short salted hash (salt is random per process), never the address |
| `rate_limits` | Rejection totals since startup: `rejected_connections`, `rejected_messages`, `rejected_events` |

### Response format

```json
{"success":true}
```

## Deployment

We run ours on a 1 vCPU / 1 GB RAM / 25 GB disk Digital Ocean droplet ($5/mo). Everything lives in one directory on the server — binary, `.env`, and the redb database — at `/opt/relayxyz/`.

Cross-compile from macOS with [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) and ship the binary alongside the live one:

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl
scp target/x86_64-unknown-linux-musl/release/relayxyz root@your-server:/opt/relayxyz/relayxyz.new
```

Then smoke-test, back up, and swap on the server:

```bash
cd /opt/relayxyz
RELAY_BIND=127.0.0.1:9911 RELAY_DB_PATH=/tmp/smoke.redb timeout 3 ./relayxyz.new
rm -f /tmp/smoke.redb
cp relayxyz relayxyz.bak
mv relayxyz.new relayxyz
systemctl restart relayxyz
```

If the smoke test prints `listening on 127.0.0.1:9911`, the binary is good. `relayxyz.bak` is the instant rollback: `mv` it back and restart.

### systemd

`/etc/systemd/system/relayxyz.service`:

```ini
[Unit]
Description=relayxyz nostr relay
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/relayxyz
ExecStart=/opt/relayxyz/relayxyz
EnvironmentFile=/opt/relayxyz/.env
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### Caddy

TLS is automatic. Handles WebSocket upgrades out of the box.

```
relay.example.com {
    reverse_proxy localhost:7777
}
```

### Running behind a proxy

Behind a reverse proxy, every connection comes from the proxy's address, so all clients would share one IP's limits. Tell the relay which header carries the real client IP, and bind it to loopback so nobody can reach it directly and fake that header:

```bash
RELAY_BIND=127.0.0.1:7777
RELAY_REAL_IP_HEADER=X-Forwarded-For
```

For comma-separated headers like `X-Forwarded-For`, the relay uses the rightmost entry: the one your proxy appended. If the header is missing or unparseable, it falls back to the socket address. The relay warns at startup if the header is set on a non-loopback bind, or if it's bound to loopback with no header set.

- **Caddy** sets `X-Forwarded-For` by default. Use `RELAY_REAL_IP_HEADER=X-Forwarded-For` with the config above.
- **nginx** needs it set explicitly, then use `X-Forwarded-For` (or `X-Real-IP` with the second line):

  ```nginx
  location / {
      proxy_pass http://127.0.0.1:7777;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      # or: proxy_set_header X-Real-IP $remote_addr;
  }
  ```
- **Cloudflare** (proxied DNS): use `RELAY_REAL_IP_HEADER=CF-Connecting-IP`. With Caddy or nginx behind Cloudflare, keep this setting rather than `X-Forwarded-For`; they pass the header through, and their own `X-Forwarded-For` entry would be a Cloudflare address. Only trust it if your origin accepts traffic from Cloudflare alone (firewall or authenticated origin pulls), since anyone reaching the origin directly can set it.

## Performance

Benchmarks run with rate limiting disabled, auth off, using [`maxstress`](examples/maxstress.rs). It pre-signs all events before the clock starts so the relay is the only bottleneck.

### $5/mo VPS (1 vCPU, 1 GB RAM, Digital Ocean)

200 concurrent connections (180 writers, 20 readers), 30 seconds of sustained writes. The relay and the load generator are both running on the same single core.

| Metric | Result |
|--------|--------|
| Write throughput | **~5,500 events/sec** sustained |
| Events stored | 165,036 in 30s |
| Queries served | 222 (returning 33,331 results) |
| Errors / rejected | 0 / 0 |
| Peak CPU | **100%**, 0% idle for the entire test |
| Peak memory | ~190 MB of 961 MB available |
| Binary size | 4.5 MB (static musl) |

The CPU was the only bottleneck. It never crashed, never OOM'd. TCP backpressure just throttled senders naturally.

### Apple M5 Pro (MacBook Pro, 18-core)

200 concurrent connections (180 writers, 20 readers), 30 seconds. Relay and load generator share the machine over localhost.

| Metric | Result |
|--------|--------|
| Write throughput | **~10,000 events/sec** sustained |
| Read throughput | **~35,000 queries/sec** simultaneously |
| Events stored | 345,460 in 30s |
| Queries served | 1,035,222 (returning 109,354,782 results) |
| Errors / rejected | 0 / 0 |

We scaled up to 2,000 and 5,000 concurrent connections to see where it breaks. It never crashed. Some connections failed to establish under extreme load, but the ones that connected kept working fine:

| Connections | Writes/sec | Queries/sec | Stored | Errors | Outcome |
|-------------|-----------|-------------|--------|--------|---------|
| 200 | ~10,000 | ~35,000 | 345,460 | 0 | clean |
| 500 | ~9,300 | ~29,000 | 298,670 | 0 | clean |
| 2,000 | ~7,000 | ~5,200 | 212,445 | 942 | graceful degradation |
| 5,000 | ~6,700 | ~1,700 | 203,135 | 3,612 | graceful degradation, never crashed |

### Reproduce

```bash
# build
cargo zigbuild --release --target x86_64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl --example maxstress

# on the server
RELAY_REQUIRE_AUTH=false \
  RELAY_MAX_CONNECTIONS_PER_IP=0 RELAY_CONNECTIONS_PER_MINUTE=0 RELAY_MESSAGES_PER_SECOND=0 \
  RELAY_EVENT_BURST=0 RELAY_EVENTS_PER_MINUTE=0 RELAY_EVENTS_PER_DAY=0 \
  RELAY_DB_PATH=/tmp/bench.redb RELAY_BIND=127.0.0.1:9999 \
  ./relayxyz &

# blast: 200 connections, 30 seconds
./maxstress ws://127.0.0.1:9999 200 30
```

## Architecture

| File | Purpose |
|------|---------|
| `main.rs` | Startup, rate-limit summary log, shutdown on ctrl-c or SIGTERM |
| `config.rs` | Env-based config |
| `server.rs` | Accept loop, HTTP connection handling, header timeout |
| `http.rs` | HTTP routes and WebSocket upgrade |
| `client_ip.rs` | Client IP from the socket or proxy header |
| `connection.rs` | WebSocket loop: batches pipelined events, delivers live events |
| `message.rs` | EVENT, REQ, CLOSE and AUTH handling |
| `reply.rs` | Relay-to-client message formatting |
| `access.rs` | Who may read DMs |
| `event.rs` | Event struct, policy checks, id and signature verification |
| `subscription.rs` | NIP-01 filters |
| `relay.rs` | Shared state: DB, broadcast channel, connection slots, write limiters, abuse tracking |
| `limiter.rs` | Token buckets and strike counting |
| `writer.rs` | Batches writes over 5ms windows into single redb transactions |
| `db.rs` | redb storage, indexes, replacement and deletion |
| `admin.rs` | Whitelist and snapshot endpoints |
| `nip11.rs`, `homepage.rs`, `og.rs` | NIP-11 document (and the supported NIP list), homepage, Open Graph image |
| `public/` | Static assets served over HTTP (`logo.png` at `GET /public/logo`) |

## Testing

```bash
cargo test
```

For manual integration testing with [nak](https://github.com/fiatjaf/nak), see [TESTING.md](TESTING.md).
