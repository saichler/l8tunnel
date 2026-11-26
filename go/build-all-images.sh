#!/usr/bin/env bash
# Builds and pushes every l8tunnel image. The images don't depend on each
# other (each builds FROM builder and l8tunnel-security), so they build in
# parallel, each with its own log under go/build-logs/.
# Usage: go/build-all-images.sh [amd64|arm64]   (blank builds both)
ARCH="$1"
case "$ARCH" in
    ""|amd64|arm64) ;;
    *) echo "Usage: $0 [amd64|arm64]"; exit 1 ;;
esac

# "<Display name>:<directory under go/tun/>"
IMAGES=(
    "Vnet:vnet"
    "Log Vnet:log-vnet"
    "Log Agent:log-agent"
    "Backend:main"
    "Registry:registry"
    "Relay:relay"
    "Edge:edge"
    "Web UI:ui"
)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="$SCRIPT_DIR/build-logs"
rm -rf "$LOG_DIR" && mkdir -p "$LOG_DIR"

echo "*** Architecture: ${ARCH:-amd64 + arm64}; logs in $LOG_DIR ***"
declare -A PIDS
START=$SECONDS
for entry in "${IMAGES[@]}"; do
    NAME="${entry%%:*}"
    DIR="${entry##*:}"
    "$SCRIPT_DIR/tun/$DIR/build.sh" "$ARCH" > "$LOG_DIR/$DIR.log" 2>&1 &
    PIDS[$DIR]=$!
    echo "   started $NAME ($DIR.log)"
done

SUCCEEDED=()
FAILED=()
for entry in "${IMAGES[@]}"; do
    NAME="${entry%%:*}"
    DIR="${entry##*:}"
    if wait "${PIDS[$DIR]}"; then
        SUCCEEDED+=("$NAME")
        echo "   OK      $NAME"
    else
        FAILED+=("$NAME:$DIR")
        echo "   FAILED  $NAME"
    fi
done

echo ""
echo "======================================================"
echo " Build summary (arch: ${ARCH:-amd64 + arm64}, $((SECONDS - START))s)"
echo "======================================================"
for name in "${SUCCEEDED[@]}"; do echo "   OK      $name"; done
for entry in "${FAILED[@]}"; do
    NAME="${entry%%:*}"
    DIR="${entry##*:}"
    echo "   FAILED  $NAME  ($LOG_DIR/$DIR.log)"
    # The first compiler/build errors, without buildx's step prefixes.
    grep -E '\.go:[0-9]+:[0-9]+:|ERROR:' "$LOG_DIR/$DIR.log" | sed -E 's/^#[0-9]+ [0-9.]+ //' | awk '!seen[$0]++' | head -5 | sed 's/^/            /'
done
[ ${#FAILED[@]} -eq 0 ]
