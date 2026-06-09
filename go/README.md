# sniffr (Go flavor) — stub

The Go flavor is the fast single-binary twin of the Node CLI. It is **not implemented yet**.

To build it:

```bash
brew install go        # or your platform's Go toolchain
cd go
go mod init github.com/heyIshwar/sniffr
# implement: db (modernc.org/sqlite), probe interface, registry,
# secrets/perms/gitExpose/macosPosture probes, scorer, render
go build -o sniffr ./cmd/sniffr
```

Design contract (shared with the Node flavor so they stay in parity):

- Reads the same `../rules/secrets.rules.json` detector pack.
- Writes the same SQLite schema (`scans, findings, posture, config, ignores`).
- Same finding fingerprint = `sha256(probeId + resource + maskedSecret)[:16]`.
- Same posture formula: `score = 100 - min(100, round(8 * sqrt(sum(severityWeight))))`.

Parity test: run both flavors on `../testdata` fixtures and assert identical finding fingerprints.
