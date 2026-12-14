"""Pydantic v2 API contracts shared by Master, Worker, Web bridge, and Admin UI."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class BundleProfile(StrEnum):
    STANDARD = "standard"
    EXTENDED = "extended"
    ADMIN = "admin"


class JobKind(StrEnum):
    VERIFY_PROOF = "verify_proof"
    CHECK_STATEMENT = "check_statement"
    REFUTE = "refute"
    BUILD_BASE_SNAPSHOT = "build_base_snapshot"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    ERROR = "error"
    CANCELLED = "cancelled"


class JobPhase(StrEnum):
    QUEUED = "queued"
    FETCHING_BUNDLE = "fetching_bundle"
    FETCHING_CACHE = "fetching_cache"
    COMPILING_DEPS = "compiling_deps"
    COMPILING = "compiling"
    COMPILED = "compiled"
    REPLAYING = "replaying"
    CHECKING_STATEMENT = "checking_statement"
    BUILDING_BASE = "building_base"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


TERMINAL_JOB_STATUSES = frozenset(
    {
        JobStatus.ACCEPTED,
        JobStatus.REJECTED,
        JobStatus.ERROR,
        JobStatus.CANCELLED,
    }
)


class Verdict(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    ERROR = "error"


class TrustLevel(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class WorkerStatus(StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"
    DRAINING = "draining"


class ArchiveStatus(StrEnum):
    NONE = "none"
    PENDING = "pending"
    ARCHIVED = "archived"
    CONFLICT = "conflict"


class ArtifactKind(StrEnum):
    OLEAN = "olean"
    LECK_RECORD = "leck_record"
    LECK_OBJECT = "leck_object"
    BASE_SNAPSHOT = "base_snapshot"


class ErrorResponse(BaseModel):
    code: str
    message: str
    details: list[dict[str, Any]] | dict[str, Any] | None = None


class WorkerJwtClaims(BaseModel):
    sub: str
    trust: TrustLevel = TrustLevel.TRUSTED
    tier: str = "standard"
    jti: str
    iat: int
    exp: int


class ResourceLimits(BaseModel):
    cpus: float = Field(gt=0)
    memory_mb: int = Field(ge=256)
    cache_fetch_timeout_s: int = Field(default=120, ge=10)
    dep_compile_timeout_s: int = Field(default=900, ge=10)
    compile_timeout_s: int = Field(ge=10)
    replay_timeout_s: int = Field(ge=10)
    statement_timeout_s: int = Field(default=120, ge=10)
    job_timeout_s: int = Field(default=0, ge=0)
    pre_replay_timeout_s: int = Field(default=0, ge=0)
    fsize_mb: int = Field(default=1024, ge=16)

    def effective_job_timeout_s(self) -> int:
        """Hard wall-clock ceiling across all phases (0 means sum of stage budgets + 60s slack)."""
        if self.job_timeout_s > 0:
            return self.job_timeout_s
        return (
            self.cache_fetch_timeout_s
            + self.dep_compile_timeout_s
            + self.compile_timeout_s
            + self.replay_timeout_s
            + 60
        )


class ModuleHash(BaseModel):
    module: str
    sha256: str


class ProofManifest(BaseModel):
    module: str
    theorem: str
    axioms: list[str]
    rests_on: list[ModuleHash] = Field(default_factory=list)
    defs: list[ModuleHash] = Field(default_factory=list)
    entry_sha256: str
    files_sha256: dict[str, str] = Field(default_factory=dict)


class ArtifactDescriptor(BaseModel):
    cache_key: str
    module: str
    kind: ArtifactKind
    size_bytes: int = Field(gt=0)
    sha256: str
    md5_b64: str | None = None
    is_dep_rebuild: bool = False
    compression: str = ""


class PresignedGrant(BaseModel):
    cache_key: str
    kind: ArtifactKind
    method: Literal["GET", "PUT"]
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    size_bytes: int | None = None
    sha256: str | None = None
    compression: str = ""
    expires_at: datetime


class SourceGrant(BaseModel):
    module: str
    relpath: str
    sha256: str
    size_bytes: int
    url: str
    expires_at: datetime


def compute_effective_completion_ratio(
    done_modules: int | None,
    total_modules: int | None,
    done_bytes: int | None = None,
    total_bytes: int | None = None,
) -> float | None:
    """Compute anti-padding completion ratio `min(module_ratio, byte_ratio)` in `[0.0, 1.0]`.

    Returns `None` when `total_modules` is unknown or zero (e.g. phase never entered).
    When byte totals are available (> 0), taking `min(module_ratio, byte_ratio)` prevents
    gaming module-count ratios by padding a submission with trivial tiny helper files.
    """
    if total_modules is None or total_modules <= 0 or done_modules is None:
        return None
    clamped_mods = max(0, min(int(done_modules), int(total_modules)))
    mod_ratio = clamped_mods / float(total_modules)
    if total_bytes is not None and total_bytes > 0 and done_bytes is not None:
        clamped_bytes = max(0, min(int(done_bytes), int(total_bytes)))
        byte_ratio = clamped_bytes / float(total_bytes)
        ratio = min(mod_ratio, byte_ratio)
    else:
        ratio = mod_ratio
    return round(max(0.0, min(1.0, ratio)), 4)


class JobMetrics(BaseModel):
    queue_wait_ms: int = 0
    guard_ms: int | None = 0
    cache_fetch_ms: int = 0
    dep_compile_ms: int = 0
    compile_ms: int = 0
    leck_replay_ms: int = 0
    total_ms: int = 0
    file_count: int = 0
    olean_total_mb: float = 0.0
    peak_mem_mb: float = 0.0
    peak_ram_mb: float | None = Field(default=None, ge=0.0)
    peak_swap_mb: float | None = Field(default=None, ge=0.0)
    cache_hits: int = 0
    cache_misses: int = 0
    dep_rebuilt_count: int = 0
    observed_sandbox_cpu_usec: int | None = Field(
        default=None,
        ge=0,
        le=2**63 - 1,
        description=(
            "Sampled lower bound for this attempt: sum of the maximum observed cgroup v2 usage_usec "
            "per job sandbox unit. May omit unobserved units and CPU after the final sample. "
            "Excludes work outside those units; null when no sample was available."
        ),
    )
    compile_modules_total: int | None = Field(default=None, ge=0)
    compile_modules_done: int | None = Field(default=None, ge=0)
    compile_bytes_total: int | None = Field(default=None, ge=0)
    compile_bytes_done: int | None = Field(default=None, ge=0)
    compile_completion_ratio: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Anti-padding effective compile completion ratio: min(module_ratio, byte_ratio) "
            "over submission modules; null when compile phase was not entered."
        ),
    )
    compile_backoff_steps: int | None = Field(default=None, ge=0)
    compile_final_profile: str | None = Field(default=None, max_length=16)
    replay_modules_total: int | None = Field(default=None, ge=0)
    replay_modules_done: int | None = Field(default=None, ge=0)
    replay_bytes_total: int | None = Field(default=None, ge=0)
    replay_bytes_done: int | None = Field(default=None, ge=0)
    replay_completion_ratio: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Anti-padding effective Leck replay completion ratio: min(module_ratio, byte_ratio) "
            "over submission modules; null when replay progress telemetry was unavailable."
        ),
    )
    replay_backoff_steps: int | None = Field(default=None, ge=0)
    replay_final_profile: str | None = Field(default=None, max_length=16)
    failure_phase: str | None = Field(
        default=None,
        max_length=32,
        description=(
            "Execution phase where a non-accepted job terminated "
            "(e.g. fetching_bundle, fetching_cache, compiling_deps, compiling, replaying, checking_statement)."
        ),
    )


class BaseSnapshotRef(BaseModel):
    snapshot_id: str
    main_sha: str
    size_bytes: int
    sha256: str
    get_url: str | None = None


# ── Web <-> Master contracts ──────────────────────────────────────────


COMPILE_PROFILES: dict[str, tuple[int, int]] = {
    "8j1t": (8, 1),
    "4j1t": (4, 1),
    "2j1t": (2, 1),
    "1j1t": (1, 1),
}

# Legacy 2t profiles from older CLI clients gracefully map onto single-thread job-level tiers.
LEGACY_COMPILE_PROFILE_ALIASES: dict[str, str] = {
    "8j2t": "8j1t",
    "4j2t": "4j1t",
    "2j2t": "2j1t",
}


def normalize_compile_profile(raw: str | None) -> str | None:
    """Normalize optional user-declared compile concurrency ceiling; None/'auto' means adaptive default."""
    if raw is None:
        return None
    val = str(raw).strip().lower()
    if not val or val == "auto":
        return None
    val = LEGACY_COMPILE_PROFILE_ALIASES.get(val, val)
    if val not in COMPILE_PROFILES:
        allowed = ", ".join(["auto", *COMPILE_PROFILES.keys()])
        raise ValueError(f"invalid compile_profile {raw!r}; allowed: {allowed}")
    return val


class JobSubmitMeta(BaseModel):
    job_id: str = Field(min_length=4, max_length=128)
    task_id: str
    kind: Literal["verify_proof", "check_statement", "refute"]
    bundle_profile: BundleProfile = BundleProfile.STANDARD
    tier: str = "standard"
    priority: int = Field(default=0, ge=0, le=10)
    verification_priority: bool = Field(default=False, strict=True)
    compile_profile: str | None = None
    extra_compile_timeout_s: int = Field(default=0, ge=0)
    extra_replay_timeout_s: int = Field(default=0, ge=0)
    timeout_boost_reason: str = Field(default="", max_length=256)
    verification_extension_seconds: int = Field(default=0, strict=True)
    module: str
    entry_file: str | None = None
    frozen_statement: str
    statement_sha256: str
    statement_imports: list[str] = Field(default_factory=list)
    bundle_sha256: str | None = None
    submitter: str
    submitter_github_id: int | None = None
    submitted_at: datetime
    model: str = ""
    harness: str = ""
    harness_version: str = ""
    callback_url: str | None = None

    @field_validator("verification_extension_seconds")
    @classmethod
    def validate_verification_extension(cls, seconds: int) -> int:
        if seconds not in (0, 1800):
            raise ValueError("must be 0 or 1800")
        return seconds


class JobSubmitResponse(BaseModel):
    job_id: str
    verification_extension_seconds: int
    verification_priority: bool
    status: JobStatus
    phase: JobPhase = JobPhase.QUEUED
    tier: str
    priority: int = 0
    uses_grh: bool = False
    bundle_sha256: str | None = None
    file_count: int = 0
    external_imports: list[str] = Field(default_factory=list)
    extra_compile_timeout_s: int = 0
    extra_replay_timeout_s: int = 0
    effective_compile_timeout_s: int | None = None
    effective_replay_timeout_s: int | None = None
    effective_job_timeout_s: int | None = None
    parse_ms: int | None = Field(
        default=None, description="Wall time in ms for meta JSON decoding and JobSubmitMeta validation only."
    )
    guard_ms: int | None = Field(
        default=None, description="Wall time in ms from the start of meta validation through ingress checks and commit pinning."
    )
    queued_at: datetime


class JobCancelRequest(BaseModel):
    reason: str = Field(default="cancelled", max_length=4000)


class JobCancelResponse(BaseModel):
    job_id: str
    status: JobStatus
    phase: JobPhase = JobPhase.CANCELLED
    cancelled: bool


class WebJobEventPayload(BaseModel):
    event_id: str
    event_type: Literal["running", "phase", "completed", "cancelled"]
    job_id: str
    task_id: str
    attempt: int
    status: JobStatus
    phase: JobPhase = JobPhase.QUEUED
    phase_detail: str = ""
    compiled_at: datetime | None = None
    verdict: Verdict | None = None
    error_code: str | None = None
    diagnostic: str = ""
    extra_compile_timeout_s: int = 0
    extra_replay_timeout_s: int = 0
    manifest: ProofManifest | None = None
    metrics: JobMetrics | None = None
    trust_level: TrustLevel = TrustLevel.TRUSTED
    worker_id: str | None = None
    occurred_at: datetime


class WebArchivedPayload(BaseModel):
    event_id: str
    job_id: str
    task_id: str
    module: str
    archive_status: Literal["archived", "conflict"]
    commit_sha: str | None = None
    pr_url: str | None = None
    pr_number: int | None = None
    error: str | None = None
    archived_at: datetime


# ── Worker <-> Master contracts ───────────────────────────────────────


class ActiveJobProgress(BaseModel):
    job_id: str
    lease_token: str
    stage: str
    progress: str = ""
    peak_mem_mb: float = 0.0


class OssTrafficDeltaItem(BaseModel):
    category: str = Field(default="other", max_length=32)
    get_bytes: int = Field(default=0, ge=0)
    get_ops: int = Field(default=0, ge=0)
    put_bytes: int = Field(default=0, ge=0)
    put_ops: int = Field(default=0, ge=0)
    head_ops: int = Field(default=0, ge=0)
    delete_ops: int = Field(default=0, ge=0)
    local_saved_bytes: int = Field(default=0, ge=0)
    local_saved_ops: int = Field(default=0, ge=0)


class WorkerHeartbeatRequest(BaseModel):
    hostname: str = ""
    cpu_cores: int = 1
    cpu_pct: float = 0.0
    mem_used_mb: int = 0
    mem_total_mb: int = 0
    disk_free_gb: float = 0.0
    disk_total_gb: float = 0.0
    disk_used_gb: float = 0.0
    disk_min_free_gb: float = 0.0
    cache_total_gb: float = 0.0
    cache_max_gb: float = 0.0
    cache_low_gb: float = 0.0
    cache_small_gb: float = 0.0
    cache_small_files: int = 0
    cache_large_gb: float = 0.0
    cache_large_files: int = 0
    cache_ephemeral_gb: float = 0.0
    work_used_gb: float = 0.0
    worker_cpu_cores: float = 0.0
    worker_mem_mb: float = 0.0
    worker_ram_mb: float = 0.0
    worker_swap_mb: float = 0.0
    worker_peak_mem_mb: float = 0.0
    active_sandboxes: int = 0
    worker_cpu_limit: float | None = None
    worker_mem_limit_mb: int | None = None
    worker_swap_limit_mb: int | None = None
    lean_version: str = "4.36.0"
    leck_version: str = ""
    worker_version: str = ""
    zram_used_mb: float = 0.0
    zram_total_mb: float = 0.0
    zram_phys_mb: float = 0.0
    zram_compr_ratio: float | None = None
    slice_mem_used_mb: float = 0.0
    slice_mem_max_mb: float = 0.0
    base_snapshot_id: str | None = None
    active_jobs: list[ActiveJobProgress] = Field(default_factory=list)
    cache_eviction_cursor: int = 0
    oss_traffic_delta: list[OssTrafficDeltaItem] = Field(default_factory=list)


class WorkerHeartbeatResponse(BaseModel):
    server_time: datetime
    lease_extended_s: int = 60
    cancel_jobs: list[str] = Field(default_factory=list)
    active_job_limits: dict[str, ResourceLimits] = Field(default_factory=dict)
    drain: bool = False
    target_base_snapshot: BaseSnapshotRef | None = None
    master_version: str = ""
    evict_cache_keys: list[str] = Field(default_factory=list)
    cache_eviction_cursor: int = 0


class WorkerLeaseRequest(BaseModel):
    base_snapshot_id: str | None = None
    max_cpus: float | None = None
    max_memory_mb: int | None = None
    supports_bundle_profiles: bool = False
    supports_pre_replay_timeout: bool = False


class WorkerLeaseResponse(BaseModel):
    job_id: str
    attempt: int
    kind: JobKind
    task_id: str
    tier: str
    compile_profile: str | None = None
    lease_token: str
    lease_expires_at: datetime
    module: str
    entry_file: str | None = None
    bundle_profile: BundleProfile = BundleProfile.STANDARD
    frozen_statement: str = ""
    statement_sha256: str = ""
    statement_imports: list[str] = Field(default_factory=list)
    submission_dag: dict[str, list[str]] = Field(default_factory=dict)
    external_dag: dict[str, list[str]] = Field(default_factory=dict)
    external_sources_sha256: dict[str, str] = Field(default_factory=dict)
    bundle_get_url: str | None = None
    bundle_sha256: str | None = None
    target_main_sha: str | None = None
    resource_limits: ResourceLimits
    remote_cache_enabled: bool = False


class CacheKeyQuery(BaseModel):
    module: str
    cache_key: str
    kind: ArtifactKind


class CacheGetRequest(BaseModel):
    lease_token: str
    items: list[CacheKeyQuery] = Field(max_length=2048)


class CacheGetResponse(BaseModel):
    grants: list[PresignedGrant] = Field(default_factory=list)
    missing_sources: list[SourceGrant] = Field(default_factory=list)


class JobPhaseUpdateRequest(BaseModel):
    lease_token: str
    phase: JobPhase
    detail: str = Field(default="", max_length=512)
    cache_fetch_ms: int | None = None
    dep_compile_ms: int | None = None
    compile_ms: int | None = None
    peak_mem_mb: float | None = None


class JobPhaseUpdateResponse(BaseModel):
    accepted: bool
    phase: JobPhase
    lease_extended_s: int = 60


class JobLogAppendRequest(BaseModel):
    lease_token: str
    offset: int = Field(ge=0)
    chunk: str = Field(max_length=262_144)
    eof: bool = False


class JobLogAppendResponse(BaseModel):
    accepted_offset: int
    truncated: bool = False


class JobResultRequest(BaseModel):
    lease_token: str
    verdict: Verdict
    error_code: str | None = None
    diagnostic: str = ""
    manifest: ProofManifest | None = None
    metrics: JobMetrics = Field(default_factory=JobMetrics)
    new_artifacts: list[ArtifactDescriptor] = Field(default_factory=list)
    new_base_snapshot: BaseSnapshotRef | None = None


class JobResultResponse(BaseModel):
    recorded: bool
    upload_grants: list[PresignedGrant] = Field(default_factory=list)


class UploadedItem(BaseModel):
    cache_key: str
    kind: ArtifactKind
    module: str = ""
    size_bytes: int
    sha256: str
    compression: str = ""


class CacheUploadedRequest(BaseModel):
    lease_token: str
    uploaded: list[UploadedItem] = Field(default_factory=list)
    activated_base_snapshot_id: str | None = None


class CacheUploadedResponse(BaseModel):
    registered: int
    failed: list[str] = Field(default_factory=list)


# ── Public & Admin UI contracts ───────────────────────────────────────


class PublicTierSummary(BaseModel):
    tier: str
    workers_online: int
    workers_busy: int
    jobs_queued: int
    jobs_running: int


class HourlyBucket(BaseModel):
    hour_utc: str
    accepted: int = 0
    rejected: int = 0
    error: int = 0


class ErrorCountItem(BaseModel):
    error_code: str
    count: int


class StageLatencySummary(BaseModel):
    cache_fetch_p50_ms: int | None = None
    cache_fetch_p95_ms: int | None = None
    dep_compile_p50_ms: int | None = None
    dep_compile_p95_ms: int | None = None
    compile_p50_ms: int | None = None
    compile_p95_ms: int | None = None
    leck_replay_p50_ms: int | None = None
    leck_replay_p95_ms: int | None = None
    peak_mem_p95_mb: float | None = None


class HostTelemetryView(BaseModel):
    hostname: str
    workers_online: int
    workers_busy: int
    tiers: list[str] = Field(default_factory=list)
    cpu_cores: int
    cpu_pct: float
    mem_used_mb: int
    mem_total_mb: int
    disk_free_gb: float
    disk_total_gb: float = 0.0
    disk_used_gb: float = 0.0
    disk_min_free_gb: float = 0.0
    cache_total_gb: float = 0.0
    cache_max_gb: float = 0.0
    cache_low_gb: float = 0.0
    cache_small_gb: float = 0.0
    cache_small_files: int = 0
    cache_large_gb: float = 0.0
    cache_large_files: int = 0
    cache_ephemeral_gb: float = 0.0
    work_used_gb: float = 0.0
    zram_used_mb: float = 0.0
    zram_total_mb: float = 0.0
    zram_phys_mb: float = 0.0
    zram_compr_ratio: float | None = None
    slice_mem_used_mb: float = 0.0
    slice_mem_max_mb: float = 0.0
    sampled_at: datetime


class HostHistoryPoint(BaseModel):
    sampled_at: datetime
    cpu_pct: float
    mem_used_mb: int
    mem_total_mb: int
    zram_used_mb: float = 0.0
    slice_mem_used_mb: float = 0.0
    disk_used_gb: float = 0.0
    disk_total_gb: float = 0.0
    cache_total_gb: float = 0.0
    work_used_gb: float = 0.0


class MaintenanceState(BaseModel):
    enabled: bool = False
    reject_new_jobs: bool = False
    reason: str = ""
    updated_at: datetime | None = None


class MaintenanceUpdateRequest(BaseModel):
    enabled: bool | None = None
    reject_new_jobs: bool | None = None
    reason: str | None = Field(default=None, max_length=500)


class MaintenanceStatusResponse(MaintenanceState):
    jobs_running: int = 0
    jobs_queued: int = 0
    safe_to_reboot: bool = True


class PublicStatusResponse(BaseModel):
    service_version: str
    current_main_sha: str | None = None
    target_base_snapshot_id: str | None = None
    maintenance: MaintenanceState = Field(default_factory=MaintenanceState)
    tiers: list[PublicTierSummary]
    hosts: list[HostTelemetryView] = Field(default_factory=list)
    host_history: dict[str, list[HostHistoryPoint]] = Field(default_factory=dict)
    jobs_24h_total: int
    jobs_24h_accepted: int
    jobs_24h_rejected: int
    jobs_24h_error: int
    median_total_ms_24h: int | None = None
    p95_total_ms_24h: int | None = None
    worker_hours_24h: float = 0.0
    heavy_jobs_24h_count: int = 0
    heavy_jobs_24h_hours: float = 0.0
    regular_median_ms_24h: int | None = None
    cache_hits_24h: int = 0
    cache_misses_24h: int = 0
    cache_hit_rate_24h: float | None = None
    cache_pool_objects: int = 0
    cache_pool_gb: float = 0.0
    hourly_24h: list[HourlyBucket] = Field(default_factory=list)
    error_breakdown_24h: list[ErrorCountItem] = Field(default_factory=list)
    stage_latency_24h: StageLatencySummary = Field(default_factory=StageLatencySummary)
    updated_at: datetime


class AdminOverviewResponse(PublicStatusResponse):
    outbox_pending: int = 0
    archive_pending: int = 0


class OssInventoryKindStats(BaseModel):
    kind: str
    available_count: int = 0
    available_bytes: int = 0
    evicted_count: int = 0
    evicted_bytes: int = 0
    hit_count_total: int = 0


class OssCacheDailyUpload(BaseModel):
    day_utc: str
    olean_bytes: int = 0
    olean_count: int = 0
    leck_bytes: int = 0
    leck_count: int = 0
    total_bytes: int = 0
    total_count: int = 0


class OssTrafficWindowSummary(BaseModel):
    get_bytes: int = 0
    get_ops: int = 0
    put_bytes: int = 0
    put_ops: int = 0
    head_ops: int = 0
    delete_ops: int = 0
    local_saved_bytes: int = 0
    local_saved_ops: int = 0
    local_offload_ratio: float | None = None


class OssTrafficHourlyPoint(BaseModel):
    hour_utc: str
    get_bytes: int = 0
    get_ops: int = 0
    put_bytes: int = 0
    put_ops: int = 0
    head_ops: int = 0
    delete_ops: int = 0
    local_saved_bytes: int = 0
    local_saved_ops: int = 0


class OssTrafficDailyPoint(BaseModel):
    day_utc: str
    get_bytes: int = 0
    get_ops: int = 0
    put_bytes: int = 0
    put_ops: int = 0
    head_ops: int = 0
    delete_ops: int = 0
    local_saved_bytes: int = 0
    local_saved_ops: int = 0


class OssTrafficCategoryStats(BaseModel):
    category: str
    get_bytes: int = 0
    get_ops: int = 0
    put_bytes: int = 0
    put_ops: int = 0
    head_ops: int = 0
    delete_ops: int = 0
    local_saved_bytes: int = 0
    local_saved_ops: int = 0


class OssTrafficSourceStats(BaseModel):
    source_role: str
    source_id: str
    get_bytes: int = 0
    get_ops: int = 0
    put_bytes: int = 0
    put_ops: int = 0
    head_ops: int = 0
    delete_ops: int = 0
    local_saved_bytes: int = 0
    local_saved_ops: int = 0


class AdminStorageTelemetryResponse(BaseModel):
    hosts: list[HostTelemetryView] = Field(default_factory=list)
    host_history: dict[str, list[HostHistoryPoint]] = Field(default_factory=dict)
    storage_backend: str = "local"
    oss_bucket: str = ""
    oss_endpoint: str = ""
    oss_prefix: str = ""
    inventory_by_kind: list[OssInventoryKindStats] = Field(default_factory=list)
    inventory_total_available_count: int = 0
    inventory_total_available_bytes: int = 0
    inventory_total_evicted_count: int = 0
    inventory_total_evicted_bytes: int = 0
    cache_daily_uploads_14d: list[OssCacheDailyUpload] = Field(default_factory=list)
    summary_24h: OssTrafficWindowSummary = Field(default_factory=OssTrafficWindowSummary)
    summary_7d: OssTrafficWindowSummary = Field(default_factory=OssTrafficWindowSummary)
    summary_total: OssTrafficWindowSummary = Field(default_factory=OssTrafficWindowSummary)
    hourly_24h: list[OssTrafficHourlyPoint] = Field(default_factory=list)
    daily_14d: list[OssTrafficDailyPoint] = Field(default_factory=list)
    by_category_24h: list[OssTrafficCategoryStats] = Field(default_factory=list)
    by_source_24h: list[OssTrafficSourceStats] = Field(default_factory=list)
    telemetry_started_at: str | None = None
    updated_at: datetime


class StageComputeBreakdown(BaseModel):
    total_worker_hours: float = 0.0
    compile_hours: float = 0.0
    replay_hours: float = 0.0
    dep_compile_hours: float = 0.0
    dep_compile_jobs: int = 0
    cache_fetch_hours: float = 0.0
    other_hours: float = 0.0


class DurationBinStats(BaseModel):
    label: str
    jobs: int = 0
    worker_hours: float = 0.0
    compile_hours: float = 0.0
    replay_hours: float = 0.0
    dep_hours: float = 0.0
    other_hours: float = 0.0


class WorkloadClassStats(BaseModel):
    key: str
    label: str
    jobs: int = 0
    worker_hours: float = 0.0
    worker_hours_share: float = 0.0
    p50_ms: int | None = None
    p90_ms: int | None = None
    max_ms: int | None = None
    compile_hours: float = 0.0
    replay_hours: float = 0.0
    peak_mem_p90_mb: float | None = None
    peak_mem_max_mb: float | None = None


class WorkloadScatterPoint(BaseModel):
    job_id: str
    task_id: str
    kind: str
    verdict: str
    error_code: str | None = None
    file_count: int = 0
    total_ms: int
    compile_ms: int = 0
    leck_replay_ms: int = 0
    peak_mem_mb: float = 0.0
    submitter: str = ""
    finished_at: str | None = None


class AdminWorkloadAnalyticsResponse(BaseModel):
    total_jobs_24h: int = 0
    total_worker_hours_24h: float = 0.0
    stage_compute_24h: StageComputeBreakdown = Field(default_factory=StageComputeBreakdown)
    duration_bins_24h: list[DurationBinStats] = Field(default_factory=list)
    workload_classes_24h: list[WorkloadClassStats] = Field(default_factory=list)
    scatter_points_24h: list[WorkloadScatterPoint] = Field(default_factory=list)
    scatter_total_jobs: int = 0
    scatter_sampled_fast_count: int = 0
    updated_at: datetime


class WorkerView(BaseModel):
    worker_id: str
    hostname: str = ""
    trust: TrustLevel
    tier: str
    jti: str
    status: WorkerStatus
    drain_requested: bool
    lean_version: str
    leck_version: str
    worker_version: str = ""
    base_snapshot_id: str | None = None
    cpu_cores: int
    cpu_pct: float
    mem_used_mb: int
    mem_total_mb: int
    disk_free_gb: float
    worker_cpu_cores: float = 0.0
    worker_cpu_limit: float = 0.0
    worker_mem_mb: float = 0.0
    worker_ram_mb: float = 0.0
    worker_swap_mb: float = 0.0
    worker_peak_mem_mb: float = 0.0
    worker_mem_limit_mb: int = 0
    worker_swap_limit_mb: int = 0
    active_sandboxes: int = 0
    active_job_id: str | None = None
    active_job_task_id: str | None = None
    active_job_submitter: str | None = None
    active_job_file_count: int = 0
    active_job_points: int | None = None
    active_job_started_at: datetime | None = None
    active_job_compiled_at: datetime | None = None
    active_stage: str
    active_progress: str
    jobs_completed: int
    jobs_failed: int
    last_heartbeat_at: datetime


class WorkerDrainRequest(BaseModel):
    drain: bool


class IssueTokenRequest(BaseModel):
    worker_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,47}$")
    tier: str = "standard"
    trust: TrustLevel = TrustLevel.TRUSTED
    days: int = Field(default=180, ge=1, le=3650)


class IssueTokenResponse(BaseModel):
    worker_id: str
    tier: str
    trust: TrustLevel
    jti: str
    expires_at: datetime
    jwt: str
    env_snippet: str


class TimeoutBoostAuditEntry(BaseModel):
    id: int
    job_id: str
    actor: str = ""
    source: Literal["submit", "web", "admin"] = "admin"
    delta_compile_timeout_s: int = 0
    delta_replay_timeout_s: int = 0
    total_extra_compile_timeout_s: int = 0
    total_extra_replay_timeout_s: int = 0
    reason: str = ""
    idempotency_key: str | None = None
    created_at: datetime


class JobTimeoutBoostRequest(BaseModel):
    add_compile_timeout_s: int = Field(default=0, ge=0)
    add_replay_timeout_s: int = Field(default=0, ge=0)
    extra_compile_timeout_s: int | None = Field(default=None, ge=0)
    extra_replay_timeout_s: int | None = Field(default=None, ge=0)
    reason: str = Field(default="", max_length=256)
    idempotency_key: str | None = Field(default=None, max_length=128)


class JobTimeoutBoostResponse(BaseModel):
    job_id: str
    status: JobStatus
    phase: JobPhase = JobPhase.QUEUED
    applied: bool = True
    idempotent_replay: bool = False
    extra_compile_timeout_s: int = 0
    extra_replay_timeout_s: int = 0
    effective_compile_timeout_s: int
    effective_replay_timeout_s: int
    effective_job_timeout_s: int
    timeout_boost_reason: str = ""


class TierTimeoutBoostView(BaseModel):
    tier: str
    base_cache_fetch_timeout_s: int = 900
    base_dep_compile_timeout_s: int = 3600
    base_compile_timeout_s: int
    base_replay_timeout_s: int
    base_statement_timeout_s: int = 120
    base_job_timeout_s: int
    raw_job_timeout_s: int = 0
    has_override: bool = False
    max_compile_timeout_s: int
    max_replay_timeout_s: int
    max_extra_compile_timeout_s: int
    max_extra_replay_timeout_s: int
    max_extra_compile_hours: float
    max_extra_replay_hours: float


class TierTimeoutUpdateRequest(BaseModel):
    cache_fetch_timeout_s: int | None = Field(default=None, ge=10, le=86400)
    dep_compile_timeout_s: int | None = Field(default=None, ge=10, le=86400)
    compile_timeout_s: int | None = Field(default=None, ge=10, le=86400)
    replay_timeout_s: int | None = Field(default=None, ge=10, le=86400)
    statement_timeout_s: int | None = Field(default=None, ge=10, le=86400)
    job_timeout_s: int | None = Field(default=None, ge=0, le=172800)


class TimeoutBoostPolicyResponse(BaseModel):
    enabled: bool = True
    max_compile_timeout_s: int = 28800
    max_replay_timeout_s: int = 28800
    max_concurrent_boosted_global: int = 0
    max_concurrent_boosted_per_submitter: int = 0
    active_boosted_running: int = 0
    active_boosted_queued: int = 0
    tiers: dict[str, TierTimeoutBoostView] = Field(default_factory=dict)


class TimeoutBoostPolicyUpdateRequest(BaseModel):
    enabled: bool | None = None
    max_compile_timeout_s: int | None = Field(default=None, ge=60, le=86400)
    max_replay_timeout_s: int | None = Field(default=None, ge=60, le=86400)
    max_concurrent_boosted_global: int | None = Field(default=None, ge=0)
    max_concurrent_boosted_per_submitter: int | None = Field(default=None, ge=0)


class JobSummaryView(BaseModel):
    job_id: str
    task_id: str
    task_points: int | None = None
    kind: JobKind
    tier: str
    priority: int = 0
    compile_profile: str | None = None
    extra_compile_timeout_s: int = 0
    extra_replay_timeout_s: int = 0
    module: str
    submitter: str
    status: JobStatus
    phase: JobPhase = JobPhase.QUEUED
    phase_detail: str = ""
    phase_updated_at: datetime | None = None
    compiled_at: datetime | None = None
    verdict: Verdict | None = None
    error_code: str | None = None
    worker_id: str | None = None
    attempt: int
    file_count: int
    archive_status: ArchiveStatus
    archive_pr_url: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class JobListResponse(BaseModel):
    total: int
    page: int = 1
    page_size: int = 50
    total_pages: int = 1
    limit: int = 50
    offset: int = 0
    items: list[JobSummaryView]


class JobDetailResponse(JobSummaryView):
    entry_file: str | None = None
    frozen_statement: str = ""
    statement_sha256: str = ""
    submitter_github_id: int | None = None
    submitted_at: datetime
    model: str = ""
    harness: str = ""
    harness_version: str = ""
    bundle_sha256: str | None = None
    diagnostic: str = ""
    log_bytes: int = 0
    timeout_boost_reason: str = ""
    verification_extension_seconds: int = 0
    effective_compile_timeout_s: int | None = None
    effective_replay_timeout_s: int | None = None
    effective_job_timeout_s: int | None = None
    timeout_boost_history: list[TimeoutBoostAuditEntry] = Field(default_factory=list)
    parse_ms: int | None = None
    guard_ms: int | None = None
    manifest: ProofManifest | None = None
    metrics: JobMetrics | None = None
    archive_commit_sha: str | None = None
    archive_error: str | None = None
    submission_dag: dict[str, list[str]] = Field(default_factory=dict)
    external_dag: dict[str, list[str]] = Field(default_factory=dict)


class JobLogReadResponse(BaseModel):
    job_id: str
    offset: int
    next_offset: int
    total_bytes: int
    content: str
    finished: bool


class BaseSnapshotRefreshRequest(BaseModel):
    reason: str = "manual"
