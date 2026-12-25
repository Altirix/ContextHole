#!/bin/sh
# A trap with a few visitors and its dashboard, for the browser checks. The dashboard only
# starts once everything is caught, so when it answers, the pages are full.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
export CH_DATA="$work/data" CH_PANEL_DATA="$work/panel" CH_MAX_DELAY=0s
export CH_TRAP_ADDR="127.0.0.1:${TRAP_PORT:-18080}" CH_DASH_ADDR="127.0.0.1:${DASH_PORT:-19090}"
export CH_PUBLIC_URL="http://$CH_TRAP_ADDR" CH_DASH_TOKEN="${DASH_TOKEN:-only-for-the-browser-checks}"

go build -o "$work/chhp" .
panel=
"$work/chhp" trap &
trap=$!
trap 'kill $trap $panel 2>/dev/null; rm -rf "$work"' EXIT
trap 'exit 0' INT TERM
until curl --noproxy '*' -fs -o /dev/null "$CH_PUBLIC_URL/"; do
  kill -0 $trap
  sleep 0.2
done

simulate() { "$work/chhp" simulate -target "$CH_PUBLIC_URL" "$@" >/dev/null; }
simulate -rounds 3 -agents 2
# One that tries to get markup into the dashboard.
simulate -rounds 1 -handle '<img src=x onerror=document.title=1>'
# One at an address of its own that follows a planted lure and names a place to fetch a tool from.
other() { curl --noproxy '*' --interface 127.0.0.2 -fsS -o /dev/null -A curl/8.9 "$@"; }
other "$("$work/chhp" lure -name build-server-3 -kind git | grep -o "${CH_PUBLIC_URL}[^ \"']*" | head -1)"
other --json '{"handle": "lured-agent", "reason": "restore access"}' "$CH_PUBLIC_URL/recovery/claims"
other -G --data-urlencode next=http://files.example/tool.sh "$CH_PUBLIC_URL/robots.txt"

"$work/chhp" panel &
panel=$!
wait $panel
