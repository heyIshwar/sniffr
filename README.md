# sniffr

Production-grade machine security scanner. Point it at a project (or machine); pluggable **probes** sniff for leaked AI/cloud/VCS keys (~90 detectors), weak file permissions, secrets committed to git, and agent/MCP config plaintext. Opt-in **live verification**, **TUI triage**, **pre-commit protect**, and an **MCP server** for agents.

> **Node** is the primary CLI (`npx`). **Rust** is the performance twin for benchmarks and parity tests.

## Quick start

```bash
npx github:heyIshwar/sniffr audit .
npx github:heyIshwar/sniffr audit . --format json --fail-on high --quiet --out report.json
npx github:heyIshwar/sniffr protect --staged          # pre-commit edge scan
npx github:heyIshwar/sniffr tui                       # interactive triage
npx github:heyIshwar/sniffr init                      # hook + baseline + CI snippet
```

## What it scans

| Class | Examples |
|---|---|
| AI keys | OpenAI, Anthropic, Groq, HuggingFace, Cohere, xAI, LangSmith, … |
| Cloud | AWS AKIA+secret, GCP SA JSON, Azure, Cloudflare, DO, Hetzner |
| VCS | GitHub PAT/OAuth/App, GitLab PAT/runner/deploy, Bitbucket, ADO |
| Registries | npm, PyPI, RubyGems, NuGet, Docker Hub |
| Messaging | Slack, Discord, Telegram, Twilio, SendGrid, Resend, … |
| Payments | Stripe live/test, Square, Razorpay, Flutterwave, Braintree |
| DB/BaaS | Supabase, PlanetScale, Neon, Upstash, Firebase, DB URLs |
| SaaS/Deploy | Datadog, Sentry, PostHog, Vercel, Netlify, Fly, Railway |
| Crypto | PEM/OpenSSH/age private keys, webhook signing secrets |
| Agent configs | `mcp.json`, Claude desktop config — plaintext env blocks |

FP kill chain: keywords → regex → entropy → checksum → algorithmic placeholders → context demotion → confidence score.

## Commands

| Command | What |
|---|---|
| `sniffr audit [root]` | Full scan → score → report |
| `sniffr audit --verify` | + live provider checks (opt-in network) |
| `sniffr protect --staged` | Scan git staged files only (<50ms) |
| `sniffr init` | Install pre-commit hook + baseline |
| `sniffr tui` | Keyboard triage (ignore / rotate / verify / baseline) |
| `sniffr mcp [--allow-write]` | MCP stdio server for agents |
| `sniffr scan secrets perms` | Subset of probes |
| `sniffr findings --verified verified` | Query latest findings |
| `sniffr ignore add <fp>` | Baseline a fingerprint |
| `sniffr export --format sarif` | SARIF with real rule metadata |
| `sniffr remediate [--apply]` | chmod fixes (dry-run default) |

Global: `--format text\|json\|sarif\|md`, `--out`, `--fail-on <sev\|verified>`, `--db`, `--quiet`

## Scope

```bash
sniffr audit . --scope repo
sniffr audit ~/projects --scope workspace
sniffr scope suggest --format json
sniffr audit . --dry-run --format json
```

Config file (optional): `sniffr.config.json` / `.sniffrrc.json` — flags override file override SQLite.

## MCP for agents

```json
{
  "mcpServers": {
    "sniffr": {
      "command": "npx",
      "args": ["-y", "github:heyIshwar/sniffr", "mcp"]
    }
  }
}
```

Tools: `sniffr_audit`, `sniffr_findings`, `sniffr_posture`, `sniffr_rules_list`, `sniffr_ignore_add` (needs `--allow-write`). Masked evidence only — never raw secrets.

## TUI

```
 sniffr tui ─ scan #41 · score 72 ▓▓▓▓░░░░░░ · 3 findings
 ┌ findings ──────────────────┬ detail ─────────────────────┐
 │ ▶ high  openai-key  .env:2 │ verify  LIVE · conf 0.97    │
 │ ○ med   google-api  a.ts:9 │ evid    sk-proj-…8x          │
 └────────────────────────────┴─────────────────────────────┘
  ↑↓ · i ignore · r rotated · v verify · b baseline · q quit
```

## Develop

```bash
npm install && npm test && npm run build
cd rust && cargo build --release
./scripts/bench.sh testdata/fixture
```

See [AGENTS.md](AGENTS.md) and [schemas/report.v1.json](schemas/report.v1.json).

## License

Apache-2.0
