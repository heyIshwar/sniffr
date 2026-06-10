# sniffr

Machine security analysis system. Point it at a machine; pluggable **probes** sniff for leaked AI/cloud/VCS keys, weak file permissions, secrets committed to git, and host posture (FileVault / Gatekeeper / SIP / firewall). Everything lands in one **SQLite** database, gets a severity-weighted **posture score**, and renders a single-file **`release.html`** dashboard.

> **Node** is the primary CLI (`npx`). **Rust** is the performance twin for benchmarks and parity tests.

## Layout

```
sniffr/
  rules/secrets.rules.json   # shared detector pack (Node + Rust)
  schemas/report.v1.json     # JSON report schema for agents
  src/                       # Node/TypeScript (primary)
  rust/                      # Rust performance twin
  testdata/                  # parity fixtures
  scripts/bench.sh           # Node vs Rust benchmark
  AGENTS.md                  # AI agent contract
```

## Run with npx

```bash
npx github:heyIshwar/sniffr audit .
npx github:heyIshwar/sniffr scope suggest --format json
npx github:heyIshwar/sniffr audit . --format json --fail-on high --quiet --out report.json
```

## Scope

Default scan root is **current directory** if no path given.

```bash
sniffr audit .                              # cwd (default)
sniffr audit . --scope repo                 # nearest git root
sniffr audit ~/projects --scope workspace   # all git repos under path
sniffr scope suggest --format json          # suggest dirs (no scan)
sniffr audit . --dry-run --format json      # show resolved scope only
sniffr audit . --include ../app --exclude node_modules
```

| Profile | Scans |
|---|---|
| `project` | given root (default) |
| `repo` | nearest git root |
| `workspace` | git repos under root |
| `dev` | `~/projects`, `~/code`, … if present |

## Output formats

Global flags: `--format text|json|sarif|md`, `--out <path>`, `--fail-on <severity>`, `--quiet`

| Format | When |
|---|---|
| `json` | agents / automation — full `sniffr/report/v1` envelope |
| `sarif` | CI / code scanning |
| `md` | readable report |
| `text` | terminal (default) |

See [AGENTS.md](AGENTS.md) and [schemas/report.v1.json](schemas/report.v1.json).

## Commands

| Command | What |
|---|---|
| `sniffr audit [root]` | Run all enabled probes → score → dashboard |
| `sniffr scan secrets perms` | Run a subset of probes |
| `sniffr scope suggest [root]` | Suggest scan targets (no scan) |
| `sniffr score` | Latest posture score |
| `sniffr findings --severity critical` | Query latest findings |
| `sniffr probes` | List probes |
| `sniffr config list\|get\|set` | Config in SQLite |
| `sniffr ignore add <fingerprint>` | Baseline allowlist |
| `sniffr export --format json-report\|sarif\|md` | Export latest scan |
| `sniffr remediate [--apply]` | Fix perms (dry-run default) |

Global: `--db <path>` (default `~/.sniffr/sniffr.db`).

## Probes

| Probe | Category | Sniffs |
|---|---|---|
| `secrets` | Credentials | AI/cloud/VCS keys, tokens, private keys |
| `perms` | Filesystem | `.env`/key files readable by group/other |
| `git-expose` | Credentials | Secret files tracked in git |
| `macos-posture` | Encryption | FileVault, Gatekeeper, SIP, firewall |

macOS-first: `macos-posture` is Darwin-only. Rust v0.2 implements the first three probes only.

## Rust flavor (bench)

```bash
cd rust && cargo build --release
./target/release/sniffr-rs audit ../testdata/fixture --format json --quiet
./scripts/bench.sh testdata/fixture
```

Same rules, fingerprints, and SQLite schema as Node.

## Safety

- Secrets are **masked** before storage; raw values never persisted or logged.
- `sniffr.db` and `release.html` are written `chmod 600`.
- `remediate` is **dry-run** unless `--apply`.
- Use `.sniffrignore` at scan root to exclude paths.

## Quickstart (from source)

```bash
git clone https://github.com/heyIshwar/sniffr.git && cd sniffr
npm install && npm run build
npm link
sniffr audit .
```

License: Apache-2.0
