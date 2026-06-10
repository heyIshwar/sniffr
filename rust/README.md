# sniffr-rs (Rust flavor)

Performance twin of the Node CLI. Same rules, fingerprints, SQLite schema, and JSON report envelope.

## Build

```bash
cd rust
cargo build --release
```

Run from repo root so `rules/secrets.rules.json` resolves:

```bash
./rust/target/release/sniffr-rs audit testdata/fixture --format json --quiet
```

## Commands (v0.2)

| Command | Notes |
|---|---|
| `audit [root]` | secrets + perms + git-expose |
| `scan <probes...> --root <dir>` | subset |
| `probes` | list core probes |

Flags: `--format json`, `--quiet`, `--max-files N`, `--db <path>`

## Not in Rust yet

HTML dashboard, macos-posture, remediate, config, ignore — use Node flavor.

## Bench

```bash
./scripts/bench.sh testdata/fixture
```
