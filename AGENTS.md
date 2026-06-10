# AGENTS.md — sniffr agent contract

Use **Node** flavor (`npx github:heyIshwar/sniffr`) for full features. Use **Rust** (`rust/target/release/sniffr-rs`) for fast scans + parity checks.

## One-shot audit (preferred)

```bash
npx github:heyIshwar/sniffr audit . \
  --format json \
  --fail-on high \
  --quiet \
  --out /tmp/sniffr-report.json
```

- Exit `0` = no findings at/above `--fail-on` (default `high`)
- Exit `1` = findings at/above threshold
- Exit `2` = runtime error
- Exit `3` = bad args / empty scope

## Scope before scan

```bash
# suggest dirs (no scan, no secret reads beyond path listing)
npx github:heyIshwar/sniffr scope suggest --format json

# dry-run resolved scope
npx github:heyIshwar/sniffr audit . --dry-run --format json

# explicit roots + excludes
npx github:heyIshwar/sniffr audit . \
  --include ../other-app \
  --exclude node_modules \
  --exclude dist \
  --scope repo
```

| Profile | Scans |
|---|---|
| `project` | cwd / given root (default) |
| `repo` | nearest git root |
| `workspace` | all git repos under root |
| `dev` | `~/projects`, `~/code`, etc. if they exist |

## Output formats

| `--format` | Use |
|---|---|
| `json` | Full report envelope (`sniffr/report/v1`) — **use this** |
| `sarif` | CI / GitHub code scanning |
| `md` | human-readable table |
| `text` | terminal summary (default) |

Schema: [`schemas/report.v1.json`](schemas/report.v1.json)

### Report fields agents should read

- `posture.score` / `posture.counts` — overall risk
- `findings[]` — each item has `fingerprint`, `severity`, `resource`, `line`, `evidenceMasked`, `remediation`
- `actions[]` — suggested fixes; only `type=chmod` with `auto=true` is safe to auto-apply via `remediate --apply`

## Follow-up commands

```bash
# query latest scan
npx github:heyIshwar/sniffr findings --format json --severity critical

# baseline a known false positive
npx github:heyIshwar/sniffr ignore add <fingerprint> --reason "test fixture"

# dry-run fixes
npx github:heyIshwar/sniffr remediate
npx github:heyIshwar/sniffr remediate --apply   # chmod only
```

## Safety rules for agents

1. **Never** log or store raw secrets — only `evidenceMasked` from reports
2. Default scan root is **cwd** — do not scan `$HOME` unless user asks
3. Use `--max-files N` on huge trees
4. Prefer `--dry-run` when scope is uncertain
5. `rotate` actions require human confirmation — do not auto-rotate keys

## Rust bench twin

```bash
cd rust && cargo build --release
./target/release/sniffr-rs audit ../testdata/fixture --format json --quiet
./scripts/bench.sh testdata/fixture
```

Rust v0.2: `secrets`, `perms`, `git-expose` only. Same fingerprints as Node on shared fixtures.

## Shared contract (Node + Rust)

- Rules: `rules/secrets.rules.json`
- Fingerprint: `sha256(parts joined by \\0)[:16]`
- DB: `~/.sniffr/sniffr.db` (WAL SQLite)
- Posture: `100 - min(100, round(8 * sqrt(sum(severityWeight))))`
