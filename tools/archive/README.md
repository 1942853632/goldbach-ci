# Archived One-Off Migration Scripts

This directory preserves completed one-off infrastructure migration scripts from the Goldbach CI v4.5.x rollout for historical reference and auditability. They are no longer part of day-to-day operations:

- `recompress_cache_zstd.py` — Background OSS `.olean` / `.leck.tar.gz` → Zstd level 4 cache recompression (`v4.5.18`).
- `rekey_unified_baseline.py` — Zero-replay `.leck` cache re-keyer from legacy `standard` baseline onto the unified full base (`v4.5.20–v4.5.21`).
- `backfill_mismatched_leck.py` — Low-priority Leck replay backfill for pre-v4.5.21 parallel overwrite race mismatches (`v4.5.21`).
