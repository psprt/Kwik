#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/clients/android/app/libs/libkwik.aar}"
mkdir -p "$(dirname "$OUT")"

if ! command -v gomobile >/dev/null 2>&1; then
  echo "Installing gomobile..."
  go install golang.org/x/mobile/cmd/gomobile@latest
  gomobile init
fi

cd "$ROOT"
gomobile bind -target=android -androidapi=24 -ldflags="-s -w" -o "$OUT" ./clients/android/libkwik
echo "Built $OUT"
