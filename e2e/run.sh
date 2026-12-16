#!/usr/bin/env bash
# Builds the report from the committed synthetic snapshot, then opens it headless from file://.
# Playwright and its Chromium are installed inside this folder (e2e/node_modules, e2e/.browsers),
# never in the user's home. Usage: e2e/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# Two pages: the rehearsal snapshot (sign-ins, so groups and a report.json) and the replay
# snapshot (no sign-ins, but rows with nothing required for the outcome filter).
cargo run -q -- replay tests/fixtures/rehearsal-snapshot --out "$out/rehearsal" >/dev/null
cargo run -q -- replay tests/fixtures/replay-snapshot --out "$out/replay" >/dev/null
# A third, paged: the rehearsal snapshot again with a page cap just under its one-page size.
one_page=$(wc -c < "$out/rehearsal/report.html")
cargo run -q -- replay tests/fixtures/rehearsal-snapshot --out "$out/paged" --max-page-bytes $((one_page - 1)) >/dev/null
# E2E_SHOTS=<dir>, relative to the repository root: one screenshot per tab at 1280 px, per page.
if [ -n "${E2E_SHOTS:-}" ]; then mkdir -p "$E2E_SHOTS"; export E2E_SHOTS="$(cd "$E2E_SHOTS" && pwd)"; fi
cd e2e
export PLAYWRIGHT_BROWSERS_PATH="$PWD/.browsers"
export E2E_TALLY="$out/tally"
npm install --no-audit --no-fund --silent
npx --no-install playwright install chromium >/dev/null
for page in rehearsal replay; do
  echo "== $page"
  node check.mjs "$out/$page/report.html"
done
echo "== paged"
node check-pages.mjs "$out/paged"
total=$(awk '{s+=$1} END {print s+0}' "$E2E_TALLY")
[ "$total" -gt 0 ] || { echo "no page had a nothing-required row to filter"; exit 1; }
echo "nothing-required rows filtered across pages: $total"
