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
- Exit `1` = findings at/above threshold (or live key if `--fail-on verified`)
- Exit `2` = runtime error
- Exit `3` = bad args / empty scope

## Edge (pre-commit)

```bash
npx github:heyIshwar/sniffr protect --staged --quiet --fail-on high
npx github:heyIshwar/sniffr init   # installs hook + baseline
```

## Scope before scan

```bash
npx github:heyIshwar/sniffr scope suggest --format json
npx github:heyIshwar/sniffr audit . --dry-run --format json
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
| `sarif` | CI / GitHub code scanning (real `rules[]` + fingerprints) |
| `md` | human-readable table |
| `text` | terminal summary (default) |

Schema: [`schemas/report.v1.json`](schemas/report.v1.json)

### Report fields agents should read

- `posture.score` / `posture.counts` — overall risk
- `findings[]` — `fingerprint`, `severity`, `resource`, `line`, `evidenceMasked`, `confidence`, `verification`, `remediation`
- `actions[]` — suggested fixes; only `type=chmod` with `auto=true` is safe to auto-apply via `remediate --apply`

## MCP server

```bash
npx github:heyIshwar/sniffr mcp              # read-only
npx github:heyIshwar/sniffr mcp --allow-write # enables ignore_add
```

Tools: `sniffr_audit`, `sniffr_findings`, `sniffr_posture`, `sniffr_rules_list`, `sniffr_ignore_add`. Resource: `sniffr://report/latest`.

## Follow-up commands

```bash
npx github:heyIshwar/sniffr findings --format json --severity critical
npx github:heyIshwar/sniffr findings --verified verified
npx github:heyIshwar/sniffr ignore add <fingerprint> --reason "test fixture"
npx github:heyIshwar/sniffr audit . --verify --fail-on verified
npx github:heyIshwar/sniffr tui
npx github:heyIshwar/sniffr remediate
npx github:heyIshwar/sniffr remediate --apply   # chmod only
```

## Safety rules for agents

1. **Never** log or store raw secrets — only `evidenceMasked` from reports
2. Default scan root is **cwd** — do not scan `$HOME` unless user asks
3. Use `--max-files N` on huge trees
4. Prefer `--dry-run` when scope is uncertain
5. `rotate` actions require human confirmation — do not auto-rotate keys
6. `--verify` is opt-in; sends secret only to its own provider over HTTPS, never logged

## Rust bench twin

```bash
cd rust && cargo build --release
./target/release/sniffr-rs audit ../testdata/fixture --format json --quiet
./scripts/bench.sh testdata/fixture
```

Rust: `secrets`, `perms`, `git-expose` only. Same fingerprints as Node on shared fixtures.

## Shared contract (Node + Rust)

- Rules: `rules/secrets.rules.json` (`sniffr-rules/v2`)
- Fingerprint: `sha256(parts joined by \\0)[:16]`
- DB: `~/.sniffr/sniffr.db` (WAL SQLite)
- Posture: `100 - min(100, round(8 * sqrt(sum(severityWeight))))` (verified findings ×1.5)
