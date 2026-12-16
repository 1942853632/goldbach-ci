"""Leck replay progress streaming, OOM ladder calculation, and output parsing helpers."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable, Sequence

from .leck_bundle import _leck_binary_signature, _resolve_binary_path
from .sandbox import SandboxRunner, format_mem_peak

# Conservative module-parallel OOM backoff ladder for `leck` kernel replay.
# Resident `leck-worker` lanes each hold a Mathlib/GRH basis and replay peak RSS,
# so replay starts at half the compile concurrency and keeps `-t1` per lane.
DEFAULT_LECK_OOM_LADDER: tuple[tuple[int, int], ...] = (
    (4, 1),
    (2, 1),
    (1, 1),
)

LECK_PROGRESS_PREFIX = "@leck-progress "

_PROGRESS_SUPPORT_CACHE: dict[tuple[str, int], bool] = {}


def supports_leck_progress_jsonl(leck_bin: str) -> bool:
    """Return True if the installed `leck` binary accepts `match --progress jsonl` (cached by path+mtime)."""
    resolved = _resolve_binary_path(leck_bin)
    if resolved is None:
        return False
    sig = _leck_binary_signature(str(resolved))
    cached = _PROGRESS_SUPPORT_CACHE.get(sig)
    if cached is not None:
        return cached
    supported = False
    try:
        proc = subprocess.run(
            [str(resolved), "match", "--help"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        supported = "--progress" in (proc.stdout or "")
    except Exception:
        supported = False
    _PROGRESS_SUPPORT_CACHE[sig] = supported
    return supported


def strip_leck_progress_lines(stderr: str) -> str:
    """Remove structured `@leck-progress ` telemetry lines so error diagnostics stay clean."""
    if not stderr or LECK_PROGRESS_PREFIX not in stderr:
        return stderr
    return "\n".join(line for line in stderr.splitlines() if not line.startswith(LECK_PROGRESS_PREFIX))


class _LeckProgressTracker:
    """Streams per-module Leck replay logs & live stage updates from `@leck-progress ` JSONL stderr lines."""

    def __init__(
        self,
        *,
        eff_j: int,
        eff_t: int,
        expected_replay_total: int,
        log_fn: Callable[[str], None],
        stage_fn: Callable[[str], None] | None,
        sandbox: SandboxRunner,
        submission_modules: set[str] | None = None,
        verified_sub_modules: set[str] | None = None,
    ) -> None:
        self.eff_j = eff_j
        self.eff_t = eff_t
        self.expected_replay_total = max(1, int(expected_replay_total))
        self.log_fn = log_fn
        self.stage_fn = stage_fn
        self.sandbox = sandbox
        self.submission_modules = submission_modules
        self.verified_sub_modules = verified_sub_modules
        self.reused_count = 0
        self.reused_flushed = False
        self.replayed_done = 0
        self.in_flight: dict[str, tuple[float, int]] = {}

    def _flush_reused(self) -> None:
        if self.reused_count > 0 and not self.reused_flushed:
            self.reused_flushed = True
            self.log_fn(
                f"[LECK] Reused {self.reused_count} cached dependency modules ({self.eff_j}j/{self.eff_t}t)"
            )

    def handle_stderr_line(self, line: str) -> None:
        if not line.startswith(LECK_PROGRESS_PREFIX):
            return
        try:
            ev = json.loads(line[len(LECK_PROGRESS_PREFIX) :])
        except (ValueError, TypeError):
            return
        if not isinstance(ev, dict):
            return
        kind = str(ev.get("event") or "")
        if kind == "module_start":
            mod = str(ev.get("module") or "")
            if not mod:
                return
            self._flush_reused()
            self.in_flight[mod] = (time.monotonic(), int(ev.get("olean_bytes") or 0))
            return
        if kind != "module_done":
            return

        mod = str(ev.get("module") or "")
        if not mod:
            return
        self.in_flight.pop(mod, None)
        state = str(ev.get("state") or "")
        if state == "reused":
            self.reused_count += 1
            if (
                self.submission_modules is not None
                and self.verified_sub_modules is not None
                and mod in self.submission_modules
            ):
                self.verified_sub_modules.add(mod)
            return

        self._flush_reused()
        self.replayed_done += 1
        if (
            state == "replayed"
            and self.submission_modules is not None
            and self.verified_sub_modules is not None
            and mod in self.submission_modules
        ):
            self.verified_sub_modules.add(mod)
        disp_total = max(self.expected_replay_total, self.replayed_done)
        dur_ms = int(ev.get("duration_ms") or 0)
        wall_s = dur_ms / 1000.0
        restore_ms = ev.get("restore_ms")
        replay_ms = ev.get("replay_ms")
        save_ms = ev.get("save_ms")
        breakdown = ""
        if restore_ms is not None and replay_ms is not None:
            breakdown = (
                f" (imp={int(restore_ms) / 1000:.2f}s "
                f"kernel={int(replay_ms) / 1000:.2f}s "
                f"save={int(save_ms or 0) / 1000:.2f}s)"
            )
        decls = ev.get("declarations")
        decls_part = f"  decls={int(decls)}" if decls is not None else ""
        olean_bytes = int(ev.get("olean_bytes") or 0)
        olean_part = f"  olean={olean_bytes / (1024 * 1024):.2f}MiB" if olean_bytes > 0 else ""
        rss_bytes = ev.get("worker_rss_bytes")
        rss_part = f"  rss={int(rss_bytes) / (1024**3):.2f}GiB" if rss_bytes else ""
        mem_part = ""
        try:
            u = self.sandbox.get_live_usage_detail()
            if u.mem_mb > 0:
                mem_part = f"  mem={format_mem_peak(u.mem_mb, u.ram_mb, u.swap_mb)}"
        except Exception:
            pass

        if state == "replayed":
            self.log_fn(
                f"[LECK {self.replayed_done}/{disp_total}] OK   {mod}  ({self.eff_j}j/{self.eff_t}t)  "
                f"wall={wall_s:.2f}s{breakdown}{decls_part}{olean_part}{rss_part}{mem_part}"
            )
        else:
            reason = str(ev.get("reason") or "").strip()
            reason_part = f": {reason[:240]}" if reason else ""
            self.log_fn(
                f"[LECK {self.replayed_done}/{disp_total}] FAIL {mod} ({state}, {self.eff_j}j/{self.eff_t}t)  "
                f"wall={wall_s:.2f}s{rss_part}{mem_part}{reason_part}"
            )
        if self.stage_fn is not None:
            short = mod.rsplit(".", 1)[-1]
            self.stage_fn(f"replaying {self.replayed_done}/{disp_total} ({self.eff_j}j/{self.eff_t}t) · {short}")

    def format_in_flight(self) -> str:
        if not self.in_flight:
            return ""
        now = time.monotonic()
        items = sorted(self.in_flight.items(), key=lambda kv: kv[1][0])
        parts: list[str] = []
        for mod, (started, obytes) in items[:8]:
            elapsed_s = max(0.0, now - started)
            size_part = f", {obytes / (1024 * 1024):.1f}MiB" if obytes > 0 else ""
            parts.append(f"{mod} ({elapsed_s:.0f}s{size_part})")
        return ", ".join(parts)


def build_leck_ladder(
    *,
    module_count: int,
    max_cpus: float,
    memory_mb: int,
    raw_ladder: Sequence[tuple[int, int]] | None = None,
    compile_peak_mem_mb: float = 0.0,
    compile_backoff_steps: int = 0,
) -> list[tuple[int, int]]:
    """Build a clamped, deduplicated OOM backoff ladder for `leck` kernel replay.

    - Caps `j` by both `module_count` and `max_cpus` so small proofs never spawn idle workers.
    - If compilation already observed severe memory pressure (peak >= 80% of tier RAM),
      starts directly at `(1, 1)`.
    - If compilation had OOM backoffs or peak >= 55% of tier RAM, drops the top rung
      (e.g. starts at `(2, 1)` instead of `(4, 1)`) to avoid an avoidable first-round OOM.
    - Always ends with `(1, 1)`.
    """
    cpu_cap = max(1, int(max_cpus) or 1)
    mod_cap = max(1, int(module_count))
    job_cap = max(1, min(mod_cap, cpu_cap))
    source = list(raw_ladder) if raw_ladder else list(DEFAULT_LECK_OOM_LADDER)

    out: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for j, t in source:
        rung = (max(1, min(int(j), job_cap)), max(1, min(int(t), cpu_cap)))
        if rung not in seen:
            seen.add(rung)
            out.append(rung)
    if (1, 1) not in seen:
        out.append((1, 1))

    if len(out) > 1 and memory_mb > 0:
        peak_ratio = compile_peak_mem_mb / float(memory_mb)
        if peak_ratio >= 0.80:
            return [(1, 1)]
        if compile_backoff_steps > 0 or peak_ratio >= 0.55:
            out = out[1:]
    return out


def _format_failed_module_reasons(modules: Sequence[object], *, max_items: int = 12) -> str:
    """Summarize failing Leck `ModuleReport` entries with root causes first.

    Supports both Leck's current `ModuleReport` schema (`name` / `state` / `reason`, where
    passing states are `reused` or `replayed`) and legacy mock entries (`module` / `outcome`).
    """
    primary: list[str] = []
    secondary: list[str] = []
    for entry in modules:
        if not isinstance(entry, dict):
            continue
        state = str(entry.get("state") or "").strip().lower()
        outcome = str(entry.get("outcome") or "").strip().lower()
        if state in {"reused", "replayed", "verified"} or outcome == "verified":
            continue
        raw_reason = entry.get("reason") or entry.get("code")
        if not state and not outcome and not raw_reason:
            continue
        mod_name = str(entry.get("name") or entry.get("module") or "<unknown>").strip()
        reason = str(raw_reason or state or outcome or "verification failed").strip()
        formatted = f"{mod_name}: {reason}"
        if reason.startswith("blocked by ") or reason == "a required dependency failed":
            secondary.append(formatted)
        else:
            primary.append(formatted)
    ordered = [*primary, *secondary]
    if not ordered:
        return ""
    if max_items > 0 and len(ordered) > max_items:
        shown = "; ".join(ordered[:max_items])
        return f"{shown} (+{len(ordered) - max_items} more)"
    return "; ".join(ordered)


def _parse_json_tail(stdout: str) -> dict | None:
    text = (stdout or "").strip()
    if not text:
        return None
    for candidate in [text, *reversed(text.splitlines())]:
        s = candidate.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None
