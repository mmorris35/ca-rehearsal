#!/usr/bin/env bash
# Builds the report from the committed synthetic snapshot, then opens it headless from file://.
# Playwright and its Chromium are installed inside this folder (e2e/node_modules, e2e/.browsers),
# never in the user's home. Usage: e2e/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cargo run -q -- replay tests/fixtures/rehearsal-snapshot --out "$out/report" >/dev/null
cd e2e
export PLAYWRIGHT_BROWSERS_PATH="$PWD/.browsers"
npm install --no-audit --no-fund --silent
npx --no-install playwright install chromium >/dev/null
node check.mjs "$out/report/report.html"
