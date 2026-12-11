#!/bin/bash
# Run an original Linux game under LD_AUDIT inside WSL2 and write the import log (JSONL).
# Usage (inside WSL, as root):
#   GAME_ROOT=/path/to/copy-of-install GAME_BIN=bin/linux_x64/game HOME_DIR=/path/to/home LOG=/root/orig.jsonl \
#     AUDIT_SO=/path/to/libshadow_audit.so ./run-oracle.sh [seconds]
# The game root and home are bind-mounted at /game and /home/ats in a private mount namespace, so path
# strings match the recompiled loader's virtual layout. Nothing outside the namespace changes.
# Set CPUFREQ_KHZ to overlay a cpufreq file (WSL2 has none; the recompiled loader synthesizes one).
set -e
SECS=${1:-300}
: "${GAME_ROOT:?}" "${GAME_BIN:?}" "${HOME_DIR:?}" "${LOG:?}" "${AUDIT_SO:?}"
export GAME_ROOT GAME_BIN HOME_DIR LOG AUDIT_SO SECS CPUFREQ_KHZ SHADOW_MAX
rm -f "$LOG"
cat > /tmp/shadow-inner.sh <<'X'
mkdir -p /game /home/ats
mount --bind "$GAME_ROOT" /game
mount --bind "$HOME_DIR" /home/ats
if [ -n "$CPUFREQ_KHZ" ]; then
  mkdir -p /tmp/shadow-ov/upper/cpufreq /tmp/shadow-ov/work
  echo "$CPUFREQ_KHZ" > /tmp/shadow-ov/upper/cpufreq/cpuinfo_max_freq
  mount -t overlay overlay -o lowerdir=/sys/devices/system/cpu/cpu0,upperdir=/tmp/shadow-ov/upper,workdir=/tmp/shadow-ov/work /sys/devices/system/cpu/cpu0
fi
cp "$AUDIT_SO" "/game/$(dirname "$GAME_BIN")/libshadow_audit.so"
cd "/game/$(dirname "$GAME_BIN")"
env -i HOME=/home/ats USER=ats PWD=/game LANG=en_US.UTF-8 PATH=/usr/bin:/bin SHELL=/bin/sh DISPLAY=:0 SteamAppId="${STEAM_APP_ID:-0}" SteamGameId="${STEAM_APP_ID:-0}" \
  LD_AUDIT="/game/$(dirname "$GAME_BIN")/libshadow_audit.so" SHADOW_LOG="$LOG" SHADOW_MAX="${SHADOW_MAX:-3000000}" \
  timeout -s KILL "$SECS" nice -n 10 "./$(basename "$GAME_BIN")"
X
unshare -m bash /tmp/shadow-inner.sh || echo "exit $?"
rmdir /game /home/ats 2>/dev/null || true
