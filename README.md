# sniffr

Machine security analysis system. Point it at a machine; pluggable **probes** sniff for leaked AI/cloud/VCS keys, weak file permissions, secrets committed to git, and host posture (FileVault / Gatekeeper / SIP / firewall). Everything lands in one **SQLite** database, gets a severity-weighted **posture score**, and renders a single-file **`release.html`** dashboard.

> Secret-leak detection is one module. New checks plug in as probes without touching the core.

## Layout

```
sniffr/
  rules/secrets.rules.json   # shared detector pack (Node + Go both read this)
  src/                       # Node/TypeScript flavor (working)
  go/                        # Go flavor (stub — needs `go install`)
```

## Run with npx (no clone needed)

```bash
npx github:heyIshwar/sniffr audit ~/projects
npx github:heyIshwar/sniffr probes
```

Or install once, then use `sniffr` directly:

```bash
npm install -g github:heyIshwar/sniffr
sniffr audit ~/projects
```

## Quickstart (from source)

```bash
git clone https://github.com/heyIshwar/sniffr.git && cd sniffr
npm install
npm run build
npm link            # exposes `sniffr` + `npx sniffr` globally (no registry needed)

npx sniffr audit ~/projects
npx sniffr probes
```

`sniffr <cmd>` works too (same global bin). During development: `npm run dev -- audit ~/projects` (via `tsx`).

To unlink later: `npm unlink -g sniffr`.

## Commands

| Command | What |
|---|---|
| `sniffr audit [root]` | Run all enabled probes -> score -> render dashboard |
| `sniffr scan secrets perms` | Run a subset of probes |
| `sniffr score` | Latest posture score + per-category breakdown |
| `sniffr findings --severity critical` | Query findings from the latest scan |
| `sniffr probes` | List probes + enabled state |
| `sniffr config list\|get\|set` | Config, stored in SQLite (not dotfiles) |
| `sniffr ignore add <fingerprint>` | Baseline allowlist (in db) |
| `sniffr export --format sarif\|json\|md` | On-demand export from db |
| `sniffr remediate [--apply]` | Fix perms / guidance; dry-run by default |

Global: `--db <path>` (default `~/.sniffr/sniffr.db`).

## Probes

| Probe | Category | Sniffs |
|---|---|---|
| `secrets` | Credentials | AI/cloud/VCS keys, tokens, private keys, DB URLs (keyword pre-filter + regex + entropy) |
| `perms` | Filesystem | `.env`/key/credential files readable by group/other |
| `git-expose` | Credentials | Secret files tracked in git |
| `macos-posture` | Encryption | FileVault, Gatekeeper, SIP, firewall |

Add a probe: implement the `Probe` interface (`src/types.ts`), register it in `src/registry.ts`. No core change.

> macOS-first today: `macos-posture` only runs on Darwin; other probes are cross-platform.

## Data model (SQLite)

`scans` · `findings` (de-duped by fingerprint, history via scan links) · `posture` (score trend) · `config` · `ignores`.

## Safety

- Secrets are **masked** before storage (e.g. `sk-or-v1-a…b1c2d3`); the raw value is never persisted or logged.
- `sniffr.db` and `release.html` are written `chmod 600`.
- `remediate` is **dry-run** unless `--apply`.
- Live verification (planned `--verify`) is read-only and opt-in.

## Status

- Node flavor: working (`audit`, `scan`, `score`, `findings`, `probes`, `config`, `ignore`, `export`, `remediate`, HTML render).
- Go flavor: stub. Install Go (`brew install go`) then build `go/` for a single static binary using the same `rules/` pack and SQLite schema.
- Planned: live `--verify`, `serve` web UI, `github` remote scan, SSH/network/persistence probes, npm registry publish (today `npx github:heyIshwar/sniffr` works without the registry).

License: Apache-2.0
