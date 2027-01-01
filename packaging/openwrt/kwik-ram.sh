#!/bin/sh
# Zero-flash-wear RAM launcher & watchdog for 512MB/1GB OpenWrt routers (e.g. GL-MT3600BE / GL-MT5000).
# Usage: sh kwik-ram.sh <config.jsonc> [profile]
set -eu

CFG="${1:-/etc/kwik/config.jsonc}"
PROFILE="${2:-openwrt}"
BIN="/tmp/kwik"
LOG="/tmp/kwik.log"
PIDFILE="/tmp/kwik.pid"

# Tight Go GC tuning for low-RAM routers (prevents OOM under 512MB RAM).
export GOGC="${GOGC:-30}"
export GOMEMLIMIT="${GOMEMLIMIT:-80MiB}"

if [ ! -x "$BIN" ]; then
  if [ -x /usr/bin/kwik ]; then
    cp /usr/bin/kwik "$BIN"
    chmod +x "$BIN"
  else
    echo "[kwik-ram] error: $BIN not found" >&2
    exit 1
  fi
fi

# Stop any prior instance safely by checking /proc/$p/cmdline
if [ -f "$PIDFILE" ]; then
  OLD="$(cat "$PIDFILE" 2>/dev/null || true)"
  if [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ] && grep -q "kwik" "/proc/$OLD/cmdline" 2>/dev/null; then
    kill "$OLD" 2>/dev/null || true
    sleep 1
  fi
  rm -f "$PIDFILE"
fi

echo "[kwik-ram] validating config ($CFG, profile=$PROFILE)..."
"$BIN" check -c "$CFG" --profile "$PROFILE"

echo "[kwik-ram] starting watchdog (GOGC=$GOGC GOMEMLIMIT=$GOMEMLIMIT)..."
(
  while true; do
    "$BIN" run -c "$CFG" --profile "$PROFILE" >>"$LOG" 2>&1 || true
    echo "[kwik-ram] exited, restarting in 3s..." >>"$LOG"
    sleep 3
  done
) &
echo "$!" > "$PIDFILE"
echo "[kwik-ram] running pid=$(cat "$PIDFILE"), log=$LOG"
