#!/bin/bash
# Turns the reports of a test run into badges for shields.io.
# Usage: badges.sh <folder with the reports> <folder for the badges>
set -euo pipefail
mkdir -p "$2"

badge() { # file, label, number, suffix, green from, yellow from
  jq -n --arg label "$2" --argjson n "$3" --arg suffix "$4" --argjson green "$5" --argjson yellow "$6" \
    '{schemaVersion: 1, label: $label, message: "\($n)\($suffix)", color: (if $n >= $green then "brightgreen" elif $n >= $yellow then "yellow" else "red" end)}' >"$out/$1.json"
}
out=$2
badge coverage coverage "$(cat "$1/coverage/total.txt")" % 80 60
for category in performance accessibility; do
  # The worst page counts. Of its three runs, Lighthouse picked the middle one.
  score=$(jq --arg c $category '[.[] | select(.isRepresentativeRun) | .summary[$c]] | min * 100 | round' "$1/lighthouse/manifest.json")
  badge "lighthouse-$category" "lighthouse $category" "$score" "" 90 75
done
