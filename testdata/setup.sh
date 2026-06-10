#!/usr/bin/env bash
# Init git in fixture so git-expose probe has tracked files to detect.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/fixture" && pwd)"
cd "$ROOT"
if [[ ! -d .git ]]; then
  git init -q
  git add .env src/config.ts
  git -c user.email=fixture@test.local -c user.name=fixture commit -q -m "fixture"
fi
