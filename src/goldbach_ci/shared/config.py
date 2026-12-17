"""TOML + environment configuration models for Goldbach CI Master and Worker."""

from __future__ import annotations

import os
import secrets
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from .protocol import ResourceLimits


class StorageConfig(BaseModel):
    backend: Literal["local", "oss"] = "local"
    local_dir: str = "/var/lib/goldbach-ci-v4/storage"
    # OSS fields (required when backend == "oss")
    oss_bucket: str = ""
    oss_region: str = "cn-hangzhou"
    oss_endpoint: str = "https://oss-cn-hangzhou.aliyuncs.com"
    oss_prefix: str = "maintenance/goldbach-main/ci-v4"
    oss_use_ecs_role: bool = False
    oss_access_key_id: str = ""
    oss_access_key_secret: str = ""
    presign_ttl_seconds: int = 7200


class CacheConfig(BaseModel):
    remote_sync: bool = False
    max_artifact_upload_mb: int = 1024


class GitHubSyncConfig(BaseModel):
    enabled: bool = False
    repo: str = ""
    remote_url: str = ""
    target_branch: str = "main"
    local_git_dir: str = "/var/lib/goldbach-ci-v4/proof-repo.git"
    poll_interval_s: int = 60
    merge_interval_s: int = 120
    merge_backlog_interval_s: int = Field(default=5, ge=1, le=60)
    merge_batch_size: int = Field(default=32, ge=1, le=100)
    dry_run: bool = False
    base_trigger_paths: list[str] = Field(
        default_factory=lambda: [
            "lean/lean-toolchain",
            "lean/lake-manifest.json",
            "lean/lakefile.toml",
            "lean/ResearchSupport/",
            "lean/Migrated/",
        ]
    )
    app_id: int = 0
    installation_id: int = 0
    private_key_path: str = ""


class AlertsConfig(BaseModel):
    enabled: bool = False
    webhook_url: str = ""
    webhook_kind: Literal["feishu", "dingtalk", "telegram", "generic"] = "feishu"
    cooldown_seconds: int = 1800
    check_interval_s: int = 60
    queue_backlog_threshold: int = 20


class TimeoutBoostConfig(BaseModel):
    """Minimal resource guardrails for per-job compile/replay timeout extensions (seconds-only)."""

    enabled: bool = True
    max_compile_timeout_s: int = Field(default=28800, ge=60, le=86400)  # 8h hard ceiling (base + extra)
    max_replay_timeout_s: int = Field(default=28800, ge=60, le=86400)   # 8h hard ceiling (base + extra)
    max_concurrent_boosted_global: int = Field(default=0, ge=0)         # 0 = unlimited
    max_concurrent_boosted_per_submitter: int = Field(default=0, ge=0)  # 0 = unlimited


class PriorityQueueConfig(BaseModel):
    """Anti-starvation concurrency limits for high-priority (`priority > 0`) proof/refute jobs."""

    max_concurrent_priority_global: int = Field(default=0, ge=0)         # 0 = unlimited
    max_concurrent_priority_per_submitter: int = Field(default=0, ge=0)  # 0 = unlimited


class StandardFastLaneConfig(BaseModel):
    """Master-side fast-lane routing for lightweight non-GRH jobs onto dedicated `standard` workers.

    When enabled, small submissions that fit all bounds AND have at least one online non-draining
    worker in `tier` (`standard`) are routed directly to `tier` even when `route_all_to_grh = true`
    is used as the fallback for everything else. If no `standard` worker is online, jobs fall back
    automatically to `grh` so nothing is ever stranded.
    """

    enabled: bool = False
    tier: str = "standard"
    max_files: int = Field(default=8, ge=1)
    max_source_bytes: int = Field(default=512 * 1024, ge=1024)
    max_external_deps: int = Field(default=16, ge=0)
    allow_grh: bool = False
    exclude_submitters: list[str] = Field(default_factory=lambda: ["goldbach-assembly"])
    allow_compile_profile: bool = False
    allow_timeout_boost: bool = False


class MasterConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8780
    public_url: str = "http://127.0.0.1:8780"
    db_path: str = "/var/lib/goldbach-ci-v4/master.sqlite"
    logs_dir: str = "/var/lib/goldbach-ci-v4/logs"
    web_callback_base_url: str = ""
    lease_timeout_s: int = 60
    reaper_interval_s: int = 15
    max_attempts: int = 2
    max_job_log_bytes: int = 4 * 1024 * 1024
    log_retention_days: int = 0  # 0 = retain job logs permanently; >0 = delete logs older than N days
    bundle_retention_days: int = 7
    grh_tier: str = "grh"
    statement_tier: str = "statement"
    route_all_to_grh: bool = False
    assembly_replay_timeout_s: int = 21600  # 6h replay budget for official @goldbach-assembly jobs (0 = tier default)

    # Secrets (injected via EnvironmentFile / env vars, never CLI args)
    # Minimal setup only needs CI_WEB_TOKEN (issued by Web) + optional CI_ADMIN_TOKEN;
    # CI_JWT_SECRET is auto-generated & persisted beside db_path when omitted.
    jwt_secret: str = ""
    admin_token: str = ""
    web_token: str = ""
    web_ingest_token: str = ""
    web_callback_secret: str = ""

    tiers: dict[str, ResourceLimits] = Field(
        default_factory=lambda: {
            "standard": ResourceLimits(
                cpus=6.0,
                memory_mb=32768,
                cache_fetch_timeout_s=900,
                dep_compile_timeout_s=3600,
                compile_timeout_s=3600,
                replay_timeout_s=2400,
                job_timeout_s=10800,
                fsize_mb=1024,
            ),
            "grh": ResourceLimits(
                cpus=8.0,
                memory_mb=49152,
                cache_fetch_timeout_s=1800,
                dep_compile_timeout_s=3600,
                compile_timeout_s=3600,
                replay_timeout_s=4500,
                job_timeout_s=12600,
                fsize_mb=1024,
            ),
        }
    )
    storage: StorageConfig = Field(default_factory=StorageConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    github_sync: GitHubSyncConfig = Field(default_factory=GitHubSyncConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    timeout_boost: TimeoutBoostConfig = Field(default_factory=TimeoutBoostConfig)
    priority_queue: PriorityQueueConfig = Field(default_factory=PriorityQueueConfig)
    standard_fast_lane: StandardFastLaneConfig = Field(default_factory=StandardFastLaneConfig)

    @classmethod
    def load(cls, config_path: Path | None = None) -> MasterConfig:
        raw: dict = {}
        if config_path is not None:
            raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
        cfg = cls.model_validate(raw)

        # Environment variables strictly take precedence over TOML
        env_map = {
            "CI_MASTER_HOST": ("host", str),
            "CI_MASTER_PORT": ("port", int),
            "CI_MASTER_PUBLIC_URL": ("public_url", str),
            "CI_DB_PATH": ("db_path", str),
            "CI_LOGS_DIR": ("logs_dir", str),
            "CI_WEB_CALLBACK_BASE_URL": ("web_callback_base_url", str),
            "CI_JWT_SECRET": ("jwt_secret", str),
            "CI_ADMIN_TOKEN": ("admin_token", str),
            "CI_WEB_TOKEN": ("web_token", str),
            "CI_WEB_INGEST_TOKEN": ("web_ingest_token", str),
            "CI_WEB_CALLBACK_SECRET": ("web_callback_secret", str),
        }
        for env_key, (attr, caster) in env_map.items():
            val = os.environ.get(env_key)
            if val is not None and val != "":
                setattr(cfg, attr, caster(val))

        # Single-token simplification: CI_WEB_TOKEN fills both ingest & callback secrets unless explicitly overridden
        if cfg.web_token:
            if not cfg.web_ingest_token:
                cfg.web_ingest_token = cfg.web_token
            if not cfg.web_callback_secret:
                cfg.web_callback_secret = cfg.web_token
        elif cfg.web_ingest_token and not cfg.web_callback_secret:
            cfg.web_callback_secret = cfg.web_ingest_token

        if os.environ.get("OSS_ACCESS_KEY_ID"):
            cfg.storage.oss_access_key_id = os.environ["OSS_ACCESS_KEY_ID"].strip()
        if os.environ.get("OSS_ACCESS_KEY_SECRET"):
            cfg.storage.oss_access_key_secret = os.environ["OSS_ACCESS_KEY_SECRET"].strip()
        if os.environ.get("OSS_BUCKET"):
            cfg.storage.oss_bucket = os.environ["OSS_BUCKET"].strip()
        if os.environ.get("OSS_ENDPOINT"):
            cfg.storage.oss_endpoint = os.environ["OSS_ENDPOINT"].strip()
        if os.environ.get("OSS_REGION"):
            cfg.storage.oss_region = os.environ["OSS_REGION"].strip()
        if os.environ.get("OSS_PREFIX"):
            cfg.storage.oss_prefix = os.environ["OSS_PREFIX"].strip()
        if os.environ.get("GITHUB_REPO"):
            cfg.github_sync.repo = os.environ["GITHUB_REPO"].strip()
        if os.environ.get("GITHUB_APP_ID"):
            cfg.github_sync.app_id = int(os.environ["GITHUB_APP_ID"].strip())
        if os.environ.get("GITHUB_APP_INSTALLATION_ID"):
            cfg.github_sync.installation_id = int(os.environ["GITHUB_APP_INSTALLATION_ID"].strip())
        if os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH"):
            cfg.github_sync.private_key_path = os.environ["GITHUB_APP_PRIVATE_KEY_PATH"].strip()
        if os.environ.get("CI_ALERT_WEBHOOK_URL"):
            cfg.alerts.webhook_url = os.environ["CI_ALERT_WEBHOOK_URL"].strip()

        if cfg.github_sync.repo and not cfg.github_sync.remote_url:
            cfg.github_sync.remote_url = f"https://github.com/{cfg.github_sync.repo}.git"
        return cfg

    def ensure_runtime_secrets(self) -> tuple[bool, bool]:
        """Auto-generate & persist internal CI_JWT_SECRET (and optional CI_ADMIN_TOKEN) beside db_path if unset.

        Returns (jwt_auto_generated, admin_auto_generated).
        """
        data_dir = Path(self.db_path).parent
        jwt_auto = False
        admin_auto = False

        if not self.jwt_secret:
            jwt_file = data_dir / ".jwt_secret"
            if jwt_file.is_file():
                self.jwt_secret = jwt_file.read_text(encoding="ascii").strip()
            else:
                data_dir.mkdir(parents=True, exist_ok=True)
                self.jwt_secret = secrets.token_hex(32)
                jwt_file.write_text(self.jwt_secret + "\n", encoding="ascii")
                try:
                    os.chmod(jwt_file, 0o600)
                except OSError:
                    pass
                jwt_auto = True

        if not self.admin_token:
            adm_file = data_dir / ".admin_token"
            if adm_file.is_file():
                self.admin_token = adm_file.read_text(encoding="ascii").strip()
            else:
                data_dir.mkdir(parents=True, exist_ok=True)
                self.admin_token = "gbci-" + secrets.token_hex(12)
                adm_file.write_text(self.admin_token + "\n", encoding="ascii")
                try:
                    os.chmod(adm_file, 0o600)
                except OSError:
                    pass
                admin_auto = True

        # Keep web_token / ingest / callback synchronized if only web_token was set programmatically
        if self.web_token:
            if not self.web_ingest_token:
                self.web_ingest_token = self.web_token
            if not self.web_callback_secret:
                self.web_callback_secret = self.web_token
        elif self.web_ingest_token and not self.web_callback_secret:
            self.web_callback_secret = self.web_ingest_token

        return jwt_auto, admin_auto


class WorkerConfig(BaseModel):
    master_url: str = "http://127.0.0.1:8780"
    worker_jwt: str = ""

    work_dir: str = "/var/lib/goldbach-ci-v4/work"
    cache_dir: str = "/var/lib/goldbach-ci-v4/cache"
    base_dir: str = "/var/lib/goldbach-ci-v4/base"
    goal_env_dir: str = "/var/lib/goldbach-ci-v4/goal-env"
    auto_warm_goal_env: bool = True
    auto_restart_on_upgrade: bool = True
    config_path: str = Field(default="", exclude=True)
    max_cache_gb: float = 500.0
    cache_low_watermark_ratio: float = 0.85
    cache_min_free_disk_gb: float = 0.0
    min_free_disk_gb: float = 5.0
    cache_fetch_concurrency: int = 6
    oss_use_internal: bool = False  # Rewrite *.oss-<region>.aliyuncs.com -> *-internal.aliyuncs.com (same-region ECS)
    # Optional Zstd compression level (1..19; 0 = disabled/legacy) for newly uploaded remote cache objects.
    # Workers always support dual-mode downloads (.olean/.olean.zst and .leck.tar.gz/.leck.tar.zst) regardless.
    olean_zstd_level: int = Field(default=0, ge=0, le=19)
    leck_zstd_level: int = Field(default=0, ge=0, le=19)

    # Execution & sandbox
    sandbox: Literal["systemd", "subprocess"] = "systemd"
    sandbox_user: str = "goldbach-sandbox"
    sandbox_slice: str = ""  # Optional parent slice (e.g. "goldbach-ci-workers.slice") for host-level memory walls
    sandbox_swap_mb: int = 0  # Optional per-sandbox swap/zram cushion in MiB (0 = MemorySwapMax=0)
    lean_bin: str = "lean"
    leck_bin: str = "leck"
    leck_worker_bin: str = "leck-worker"
    leck_kernel_shadow_enabled: bool = True
    # Absolute path to the separately provisioned Linux x86_64 Leck v0.5.4 release (contains bin/).
    leck_kernel_shadow_dir: str = "/opt/goldbach-toolchains/leck-v0.5.4"
    # Optional per-host SHA-256 overrides ({"leck": "...", "leck-worker": "..."}) for `-Ctarget-cpu=native` builds.
    leck_kernel_shadow_pins: dict[str, str] = Field(default_factory=dict)
    leck_kernel_shadow_jobs: int = Field(default=4, ge=1, le=16)
    leck_kernel_shadow_threads: int = Field(default=4, ge=1, le=16)
    leck_kernel_shadow_max_cpus: float = Field(default=0.0, ge=0.0, le=64.0)
    leck_kernel_shadow_memory_mb: int = Field(default=8192, ge=1024)
    leck_kernel_shadow_timeout_s: int = Field(default=120, ge=10, le=3600)
    expected_lean_version: str = "4.36.0"
    mock_executor: bool = False  # Only for local tests / dev dry-run without Lean

    # Optional per-host hard ceiling (takes min with Master tier limits)
    max_cpus: float | None = None
    max_memory_mb: int | None = None
    max_parallel_modules: int = 8
    oom_backoff_ladder: list[tuple[int, int]] = Field(
        default_factory=lambda: [(8, 1), (4, 1), (2, 1), (1, 1)]
    )
    # Conservative module-parallel OOM backoff ladder for `leck` kernel replay:
    # each lane keeps a resident Mathlib/GRH leck-worker, so replay defaults to half the compile
    # concurrency with -t1 to bound per-worker RSS. On OOM, already-replayed modules stay
    # persisted in --artifact-dir and are reused in ~0ms on the next lower rung.
    leck_oom_backoff_ladder: list[tuple[int, int]] = Field(
        default_factory=lambda: [(4, 1), (2, 1), (1, 1)]
    )
    # Proactive ZRAM thrash backoff & single-job thrash abort (cgroup v2 swap + PSI some avg60).
    # Distinguishes harmless cold swap residue (PSI ~ 0%) and brief spikes (< sustain window)
    # from active ZRAM thrashing so jobs step down concurrency cleanly instead of stalling to timeout.
    thrash_watch_enabled: bool = True
    thrash_poll_interval_s: float = Field(default=5.0, ge=0.5, le=60.0)
    thrash_swap_mb: int = Field(default=16384, ge=1024)
    thrash_psi_some_avg60: float = Field(default=15.0, ge=1.0, le=100.0)
    thrash_backoff_sustain_s: float = Field(default=120.0, ge=10.0)
    thrash_abort_sustain_s: float = Field(default=300.0, ge=30.0)
    heartbeat_interval_s: float = 10.0
    lease_wait_s: int = 20
    log_flush_interval_s: float = 3.0

    @classmethod
    def load(cls, config_path: Path | None = None) -> WorkerConfig:
        raw: dict = {}
        if config_path is not None:
            raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
        cfg = cls.model_validate(raw)
        if config_path is not None:
            cfg.config_path = str(config_path.resolve())

        if os.environ.get("CI_MASTER_URL"):
            cfg.master_url = os.environ["CI_MASTER_URL"].strip()
        if os.environ.get("CI_WORKER_JWT"):
            cfg.worker_jwt = os.environ["CI_WORKER_JWT"].strip()
        if os.environ.get("CI_WORKER_SANDBOX"):
            cfg.sandbox = os.environ["CI_WORKER_SANDBOX"].strip()  # type: ignore[assignment]
        if os.environ.get("CI_WORKER_SANDBOX_SLICE"):
            cfg.sandbox_slice = os.environ["CI_WORKER_SANDBOX_SLICE"].strip()
        if os.environ.get("CI_WORKER_SANDBOX_SWAP_MB"):
            cfg.sandbox_swap_mb = max(0, int(os.environ["CI_WORKER_SANDBOX_SWAP_MB"]))
        if os.environ.get("CI_WORKER_WORK_DIR"):
            cfg.work_dir = os.environ["CI_WORKER_WORK_DIR"].strip()
        if os.environ.get("CI_WORKER_CACHE_DIR"):
            cfg.cache_dir = os.environ["CI_WORKER_CACHE_DIR"].strip()
        if os.environ.get("CI_WORKER_BASE_DIR"):
            cfg.base_dir = os.environ["CI_WORKER_BASE_DIR"].strip()
        if os.environ.get("CI_WORKER_GOAL_ENV_DIR"):
            cfg.goal_env_dir = os.environ["CI_WORKER_GOAL_ENV_DIR"].strip()
        if os.environ.get("CI_WORKER_AUTO_WARM_GOAL_ENV"):
            cfg.auto_warm_goal_env = os.environ["CI_WORKER_AUTO_WARM_GOAL_ENV"].strip().lower() not in (
                "0",
                "false",
                "no",
                "off",
            )
        if os.environ.get("CI_WORKER_AUTO_RESTART_ON_UPGRADE"):
            cfg.auto_restart_on_upgrade = os.environ["CI_WORKER_AUTO_RESTART_ON_UPGRADE"].strip().lower() not in (
                "0",
                "false",
                "no",
                "off",
            )
        if os.environ.get("CI_WORKER_MAX_CPUS"):
            cfg.max_cpus = float(os.environ["CI_WORKER_MAX_CPUS"])
        if os.environ.get("CI_WORKER_MAX_MEMORY_MB"):
            cfg.max_memory_mb = int(os.environ["CI_WORKER_MAX_MEMORY_MB"])
        if os.environ.get("CI_WORKER_CACHE_FETCH_CONCURRENCY"):
            cfg.cache_fetch_concurrency = max(1, int(os.environ["CI_WORKER_CACHE_FETCH_CONCURRENCY"]))
        if os.environ.get("CI_WORKER_CACHE_LOW_WATERMARK_RATIO"):
            cfg.cache_low_watermark_ratio = float(os.environ["CI_WORKER_CACHE_LOW_WATERMARK_RATIO"])
        if os.environ.get("CI_WORKER_CACHE_MIN_FREE_DISK_GB"):
            cfg.cache_min_free_disk_gb = max(0.0, float(os.environ["CI_WORKER_CACHE_MIN_FREE_DISK_GB"]))
        if os.environ.get("CI_WORKER_OSS_USE_INTERNAL"):
            cfg.oss_use_internal = os.environ["CI_WORKER_OSS_USE_INTERNAL"].strip().lower() not in (
                "0",
                "false",
                "no",
                "off",
            )
        if os.environ.get("CI_WORKER_OLEAN_ZSTD_LEVEL"):
            cfg.olean_zstd_level = max(0, min(19, int(os.environ["CI_WORKER_OLEAN_ZSTD_LEVEL"])))
        if os.environ.get("CI_WORKER_LECK_ZSTD_LEVEL"):
            cfg.leck_zstd_level = max(0, min(19, int(os.environ["CI_WORKER_LECK_ZSTD_LEVEL"])))
        if os.environ.get("CI_WORKER_THRASH_WATCH_ENABLED"):
            cfg.thrash_watch_enabled = os.environ["CI_WORKER_THRASH_WATCH_ENABLED"].strip().lower() not in (
                "0",
                "false",
                "no",
                "off",
            )
        if os.environ.get("CI_WORKER_THRASH_SWAP_MB"):
            cfg.thrash_swap_mb = max(1024, int(os.environ["CI_WORKER_THRASH_SWAP_MB"]))
        if os.environ.get("CI_WORKER_THRASH_PSI_SOME_AVG60"):
            cfg.thrash_psi_some_avg60 = max(1.0, min(100.0, float(os.environ["CI_WORKER_THRASH_PSI_SOME_AVG60"])))
        if os.environ.get("CI_WORKER_THRASH_BACKOFF_SUSTAIN_S"):
            cfg.thrash_backoff_sustain_s = max(10.0, float(os.environ["CI_WORKER_THRASH_BACKOFF_SUSTAIN_S"]))
        if os.environ.get("CI_WORKER_THRASH_ABORT_SUSTAIN_S"):
            cfg.thrash_abort_sustain_s = max(30.0, float(os.environ["CI_WORKER_THRASH_ABORT_SUSTAIN_S"]))
        return cfg
