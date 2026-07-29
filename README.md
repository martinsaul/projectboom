# Boomgate

A small, self-contained **honeypot** for wasting the time of vulnerability scanners
and SSH brute-forcers. Two tiny Go services:

- **boomgate-http** — serves a **gzip bomb** (a few MB on the wire that decompresses
  to gigabytes) with `Content-Encoding: gzip`, so the attacker's HTTP client
  transparently inflates it. Emits structured JSON telemetry over MQTT and can
  optionally file [X-ARF](https://github.com/abusix/xarf) abuse reports with the
  source's ISP (via RDAP + SMTP).
- **boomgate-ssh** — accepts *any* credentials and drops the attacker into a
  convincing but inert fake shell (canned command output, sandboxed read-only
  fake filesystem, dangerous commands denied), logging every credential and
  command they try.

Nothing external is required to run the honeypots — MQTT and abuse reporting are
optional and disabled by default.

## How it works

```
scanner ──▶ (your reverse proxy: route suspicious paths) ──▶ boomgate-http ──▶ gzip bomb
                                                                   │
                                                                   └─▶ MQTT telemetry / optional abuse report
attacker ──▶ :2222 ──▶ boomgate-ssh ──▶ fake shell (every keystroke logged)
```

`boomgate-http` serves a bomb to **every** request it receives — it does not do
path matching itself. In production you put it behind a reverse proxy that routes
only scanner-looking paths to it (see [Reverse proxy](#reverse-proxy)); anything
the proxy forwards gets bombed.

## Prerequisites

- **Docker Engine + Docker Compose v2** (`docker compose ...`). That's it for the
  default setup.
- Optional: a Go 1.25+ toolchain if you want to build/run the binaries directly
  without Docker.
- Optional: an MQTT broker if you want to consume telemetry; an SMTP relay if you
  want abuse reporting.

## Setup

### 1. Clone

```bash
git clone https://github.com/martinsaul/boomgate.git
cd boomgate
```

### 2. Generate a gzip bomb

At least one `*.gz` bomb must exist before `boomgate-http` starts. Generate one
(defaults to ~1 MB on disk that inflates to 1 GB):

```bash
./boomgate-http/bombs/generate.sh
# optional extras of different sizes (harder to fingerprint):
./boomgate-http/bombs/generate.sh boomgate-http/bombs/bomb2.gz 5   # 5 GB inflated
```

The `*.gz` files are gitignored — they're generated locally, never committed.

### 3. Configure (optional)

Everything runs with sane defaults; you only need this for MQTT or abuse
reporting.

```bash
cp .env.example .env
```

| Variable | Default | What it does |
|----------|---------|--------------|
| `MQTT_BROKER` | `tcp://mqtt:1883` | MQTT broker for hit telemetry. Point it at your broker, or leave it unreachable to run without telemetry. |
| `MQTT_TOPIC` | `boomgate/hits` | Topic hits are published to (comma-separated to publish to several). |
| `MQTT_USER` / `MQTT_PASS` | *(empty)* | Broker credentials, if yours requires auth. |
| `ABUSE_ENABLED` | `false` | Send X-ARF abuse reports for hostile source IPs. **Off by default** — see [Abuse reporting](#abuse-reporting-optional). |
| `ABUSE_FROM` / `ABUSE_ORG_EMAIL` | `abuse@example.com` / `admin@example.com` | Reporter identity used in abuse emails. |

### 4. Build and run

```bash
docker compose up -d --build
```

This brings up `boomgate-http` on **:8080** and `boomgate-ssh` on **:2222**.

### 5. Verify it's working

**HTTP bomb** — request any path; you get a small compressed response that
inflates hugely. Use `--compressed` so curl decompresses it for you:

```bash
# Headers: expect HTTP 200 + Content-Encoding: gzip
curl -sI http://localhost:8080/wp-login.php

# Size on the wire (small) vs inflated (large):
curl -s  http://localhost:8080/wp-login.php | wc -c        # e.g. ~1 MB compressed
curl -s --compressed http://localhost:8080/wp-login.php | wc -c   # e.g. ~1 GB inflated
```

**SSH fake shell** — any username/password is accepted:

```bash
ssh -p 2222 root@localhost        # try any password
# you land in a fake Alpine shell; `ls`, `cat /etc/passwd`, `whoami` all return
# canned output; nothing is real and nothing executes.
```

**Logs / telemetry:**

```bash
docker compose logs -f boomgate-http     # "hit" lines per request
docker compose logs -f boomgate-ssh      # login + command lines per session
```

## Configuration reference

### boomgate-http

| Var | Default | Purpose |
|-----|---------|---------|
| `LISTEN_ADDR` | `:80` | HTTP listen address |
| `BOMB_DIR` | `/bombs` | Directory of `*.gz` bombs (one chosen at random per request) |
| `MQTT_BROKER` | `tcp://mqtt:1883` | MQTT broker |
| `MQTT_TOPIC` | `boomgate/hits` | Publish topic(s), comma-separated |
| `MQTT_USER` / `MQTT_PASS` | *(empty)* | MQTT auth |
| `SSH_LOG_PATH` | `/var/log/boomgate/ssh.log` | Shared SSH honeypot log to tail (for combined telemetry) |
| `ABUSE_ENABLED` | `false` | Enable X-ARF abuse reports |
| `ABUSE_FROM` / `ABUSE_ORG_EMAIL` | `abuse@example.com` / `admin@example.com` | Reporter identity |
| `ABUSE_DEDUP_TTL` / `RDAP_CACHE_TTL` | `24h` / `1h` | Report dedup + RDAP cache TTLs |

Client IP is read from `CF-Connecting-IP` / `X-Forwarded-For` when present.
**Only trust those headers behind a proxy you control** — otherwise a client can
spoof its source IP into the telemetry and abuse reports.

### boomgate-ssh

| Var | Default | Purpose |
|-----|---------|---------|
| `SSH_LISTEN_ADDR` | `:2222` | SSH listen address |
| `SSH_HOST_KEY_PATH` | `/data/host_key` | Persisted host key (auto-generated on first run) |
| `SSH_LOG_DIR` | `/var/log/boomgate` | Where session logs are written |
| `SSH_SERVER_VERSION` | `SSH-2.0-OpenSSH_9.6` | Advertised banner (deception) |

## Reverse proxy

`boomgate-http` bombs everything it receives, so route only scanner-looking paths
to it and leave real traffic alone. Traefik example (label on the container),
matching common exploit paths at high priority:

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.boomgate.rule=PathRegexp(`.*(wp-|xmlrpc|phpmyadmin|\\.env|\\.git|setup\\.php|config\\.php|\\.aws|/actuator|/console/).*`)"
  - "traefik.http.routers.boomgate.priority=1000"
  - "traefik.http.services.boomgate.loadbalancer.server.port=80"
```

The same idea works with nginx (`location ~`), Caddy, or HAProxy: match suspect
paths, proxy_pass to `boomgate-http`. Anchor/scope your regex so you don't
accidentally bomb legitimate paths that merely contain a substring.

## MQTT telemetry

Each hit is published as JSON. Example (HTTP):

```json
{
  "version": 2,
  "type": "http",
  "timestamp": "2026-01-01T00:00:00Z",
  "source_ip": "203.0.113.42",
  "host": "example.com",
  "path": "/wp-admin/install.php",
  "method": "GET",
  "user_agent": "Mozilla/5.0 ...",
  "strategy": "gzipbomb",
  "bytes_sent": 33554432,
  "completed": false,
  "duration_ms": 2150,
  "abuse_reported": false
}
```

SSH events (`"type":"ssh"`) add `credentials`, `cmd_count`, and `commands`.
Subscribe with any MQTT client, or wire it into Home Assistant / a dashboard.

## Abuse reporting (optional)

With `ABUSE_ENABLED=true` and a mounted `msmtprc` (copy `msmtprc.example` →
`msmtprc`, fill in your SMTP relay), boomgate-http does an RDAP lookup for each
external source IP and emails an X-ARF v3 report to the network's abuse contact.
Internal/reserved source IPs and contacts that resolve to IANA are automatically
skipped. Enable the volume mount in `docker-compose.yml`:

```yaml
    volumes:
      - ./msmtprc:/etc/msmtprc:ro
```

**Left off by default** — turn it on deliberately, and only report genuinely
hostile traffic.

## Security notes

- The gzip bomb is inert data; it only harms a client that chooses to decompress
  the whole response.
- `boomgate-ssh` never executes anything — it's a scripted fake shell — but it is
  still an internet-facing SSH listener; run it isolated.
- Don't commit real bombs (huge) or a real `msmtprc` (holds a password) — both are
  gitignored.

## License

MIT — see [LICENSE](LICENSE).
