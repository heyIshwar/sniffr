#!/usr/bin/env bash
# Compare Node vs Rust scan performance on a fixture directory.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURE="${1:-$ROOT/testdata/fixture}"
RUNS="${2:-3}"
NODE_DB="/tmp/sniffr-bench-node.db"
RUST_DB="/tmp/sniffr-bench-rust.db"

cd "$ROOT"
npm run build -s 2>/dev/null || npm run build -s
cargo build --release -q --manifest-path "$ROOT/rust/Cargo.toml"

median() {
  python3 - "$@" <<'PY'
import sys, statistics
vals = [float(x) for x in sys.argv[1:]]
print(int(statistics.median(vals)))
PY
}

# Parity compares shared probes only (secrets/perms/git-expose).
SHARED='secrets,perms,git-expose'

fingerprints() {
  local flavor="$1"
  local db="$2"
  if [[ "$flavor" == "node" ]]; then
    node dist/index.js scan secrets perms git-expose --root "$FIXTURE" --format json --quiet --db "$db" 2>/dev/null \
      | python3 -c "import json,sys; print(','.join(sorted(f['fingerprint'] for f in json.load(sys.stdin)['findings'] if f.get('probeId') in ('secrets','perms','git-expose'))))" || true
  else
    "$ROOT/rust/target/release/sniffr-rs" --db "$db" audit "$FIXTURE" --format json --quiet 2>/dev/null \
      | python3 -c "import json,sys; print(','.join(sorted(f['fingerprint'] for f in json.load(sys.stdin)['findings'])))" || true
  fi
}

bench_flavor() {
  local flavor="$1"
  local db="$2"
  local i start end
  for i in $(seq 1 "$RUNS"); do
    rm -f "$db"
    start=$(python3 -c "import time; print(int(time.time()*1000))")
    if [[ "$flavor" == "node" ]]; then
      node dist/index.js scan secrets perms git-expose --root "$FIXTURE" --format json --quiet --db "$db" >/dev/null 2>&1 || true
    else
      "$ROOT/rust/target/release/sniffr-rs" --db "$db" audit "$FIXTURE" --format json --quiet >/dev/null 2>&1 || true
    fi
    end=$(python3 -c "import time; print(int(time.time()*1000))")
    echo $((end - start))
  done
}

node_times=($(bench_flavor node "$NODE_DB"))
rust_times=($(bench_flavor rust "$RUST_DB"))
node_med=$(median "${node_times[@]}")
rust_med=$(median "${rust_times[@]}")

rm -f "$NODE_DB" "$RUST_DB"
node_fp=$(fingerprints node "$NODE_DB")
rust_fp=$(fingerprints rust "$RUST_DB")
node_count=$(echo "$node_fp" | tr ',' '\n' | grep -c . || echo 0)
rust_count=$(echo "$rust_fp" | tr ',' '\n' | grep -c . || echo 0)
parity="false"
[[ "$node_fp" == "$rust_fp" ]] && parity="true"

cat <<JSON
{
  "fixture": "$FIXTURE",
  "runs": $RUNS,
  "node": { "medianMs": $node_med, "findings": $node_count },
  "rust": { "medianMs": $rust_med, "findings": $rust_count },
  "parity": { "fingerprintsMatch": $parity }
}
JSON
