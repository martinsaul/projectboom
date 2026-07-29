# Bombs

Drop one or more gzip **bomb** files (`*.gz`) here. `boomgate-http` picks one at
random per request and streams it with `Content-Encoding: gzip`, so a client that
decompresses it inflates a tiny download into gigabytes.

The `*.gz` files are **gitignored** (they're large binaries). Generate one:

```bash
./generate.sh                 # ~1 MB on disk -> 1 GB inflated, writes bomb1.gz
./generate.sh bomb2.gz 5      # 5 GB inflated
```

Add a few of different sizes to resist hash-based fingerprinting. At least one
`*.gz` must be present for `boomgate-http` to start.
