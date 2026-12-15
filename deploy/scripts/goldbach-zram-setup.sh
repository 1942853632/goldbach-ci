#!/usr/bin/env bash
set -euo pipefail

# Idempotent setup for a zstd ZRAM swap device (priority 100 > disk swap).
# CRITICAL: Always enforce (slice MemoryMax + ZRAM_MEM_LIMIT) <= 0.90 * TotalRAM
# because zsmalloc backing pages are charged to kernel slab outside cgroup v2 limits!
#   - 256 GiB host default: ZRAM_SIZE=512G, ZRAM_MEM_LIMIT=64G (paired with slice MemoryMax=166G)
#   - 128 GiB host override: ZRAM_SIZE=384G, ZRAM_MEM_LIMIT=34G (paired with slice MemoryMax=80G)
ZRAM_SIZE="${ZRAM_SIZE:-512G}"
ZRAM_MEM_LIMIT="${ZRAM_MEM_LIMIT:-64G}"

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
