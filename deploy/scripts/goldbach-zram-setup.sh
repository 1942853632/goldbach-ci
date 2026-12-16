#!/usr/bin/env bash
set -euo pipefail

# Idempotent setup for a zstd ZRAM swap device (priority 100 > disk swap).
# CRITICAL: Always enforce (slice MemoryMax + ZRAM_MEM_LIMIT) <= TotalRAM - 8..15G
# because zsmalloc backing pages are charged to kernel slab outside cgroup v2 limits!
#   - 256 GiB host default: ZRAM_SIZE=512G, ZRAM_MEM_LIMIT=32G (paired with slice MemoryMax=204G)
#   - 128 GiB host override: ZRAM_SIZE=384G, ZRAM_MEM_LIMIT=16G (paired with slice MemoryMax=100G)
ZRAM_SIZE="${ZRAM_SIZE:-512G}"
ZRAM_MEM_LIMIT="${ZRAM_MEM_LIMIT:-32G}"

if swapon --show=NAME --noheadings | grep -qE '^/dev/zram'; then
  exit 0
fi

modprobe zram
udevadm settle || true
DEV=$(zramctl --find --algorithm zstd --size "$ZRAM_SIZE")
DEV_NAME=$(basename "$DEV")
echo "$ZRAM_MEM_LIMIT" > "/sys/block/${DEV_NAME}/mem_limit"
mkswap -L goldbach-zram "$DEV" >/dev/null
swapon -p 100 "$DEV"
