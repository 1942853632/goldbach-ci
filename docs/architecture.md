# Goldbach CI v4 (`v4.6.0`) — 系统架构设计

本文档描述 `goldbach-ci`（CI v4）的内部架构、通信协议、五段独立超时模型 + 总硬限、自适应 OOM 与 PSI+Swap ZRAM 抖动降级并发（`8j1t → 4j1t → 2j1t → 1j1t`）、统一全量基座与 Zstd 双模缓存、`leck v0.5.3` 内核重放与题面 `goal-env` 快照、可信预编译 `.olean` 快车道、Commit SHA Pinning、双层 `cgroup v2` 隔离以及零中断自动滚动升级设计。

> 实战背景、历史痛点与现网实测数据另见 **[技术实战复盘报告](technical-report.md)**。

---

## 1. 架构总览

```mermaid
flowchart LR
    Web["goldbach-web\n(研究台控制面)"]
    Admin["运维浏览器\n(/ & /admin Vue 3 SPA)"]
    GH["GitHub 主证明仓\n(goldbach-proofs)"]
    Obj["对象存储\n(Alibaba OSS 或 Master LocalStorage)"]

    subgraph MasterHost["CI Master (单进程 FastAPI + SQLite WAL)"]
        API["分域 REST API & Vue SPA"]
        Guard["Policy v4 毫秒级预检"]
        Sched["调度器 / 租约回收 / Outbox / Merge Train"]
        DB["SQLite WAL (jobs / metrics / workers / cache / outbox / kv)"]
        Git["bare proof-repo.git (含 Commit Pin)"]
    end

    subgraph Workers["Zero-Git Worker 集群 (纯出站 HTTPS)"]
        WStmt["statement Worker\n(4C / 16G + goal-env)"]
        WStd["standard 快车道 Workers\n(8C / 32G + ZRAM 气囊)"]
        WGrh["grh 重算 Workers\n(16C / 64G + ZRAM 气囊)"]
        LCache["宿主机共享 LRU 缓存\n(0ms 硬链接 + 统一全量只读基座)"]
    end

    Web -->|"POST /ci/v4/jobs (multipart)\nGET status/log · POST cancel"| API
    Sched -->|"HMAC-SHA256 Outbox\n/events & /archived"| Web
    Admin -->|"HTTP/HTTPS"| API
    Sched <-->|"轮询 main / 提 PR 批量合入"| GH
    API <-->|"预签名 URL / 元数据"| Obj

    WStmt -->|"Bearer JWT (7 REST 端点)"| API
    WStd -->|"Bearer JWT (7 REST 端点)"| API
    WGrh -->|"Bearer JWT (7 REST 端点)"| API
    WStmt -.->|"短期预签名直传 GET/PUT (Zstd)"| Obj
    WStd -.->|"短期预签名直传 GET/PUT (Zstd)"| Obj
    WGrh -.->|"短期预签名直传 GET/PUT (Zstd)"| Obj
    WStmt --- LCache
    WStd --- LCache
    WGrh --- LCache
```

### 核心设计原则

1. **控制面与执行面彻底解耦**：Web 只感知作业提交、阶段、裁决与归档；Worker 仅面向 Master 通信，无 Git/GitHub 凭据、无 OSS 密钥、无公网入站端口；Master（`OOMScoreAdjust=-900`）重启 `< 2s` 且不中断在跑任务。
2. **无状态 Worker 鉴权与弹性接入**：HS256 JWT 内嵌 `sub`（`worker_id`）、`tier`、`trust`、`jti`、`exp`。`v1` 严格拒收 `trust="untrusted"`，支持 5 分钟热接入外部按量/高校支援节点；长轮询遇到瞬时 `HTTP 429/5xx` 自动指数退避自愈，不退出进程。
3. **单一真相源 + Commit SHA Pinning + Merge Train 自愈**：所有允许被外部引用的社区模块必须已合入主干 `main`；作业入队时在 `proof-repo.git` 通过 `refs/goldbach-ci/pins/<sha>` 锁定提交避免源码漂移；Merge Train 合入时具备冲突/限流重试与孤儿 PR/远端分支自动清理能力。

---

## 2. Worker ↔ Master 7 个 REST 端点

全部要求 `Authorization: Bearer <Worker JWT>`，除 `/heartbeat` 与 `/jobs/lease` 外均校验 `(worker_id, lease_token)` 防脑裂（失效或已被回收的租约返回 `403`）：

| 端点 | 方法 | 频率 / 时机 | 作用 |
| --- | --- | --- | --- |
| `/api/worker/v1/heartbeat` | `POST` | 每 10–15s | 上报宿主机/Slice/ZRAM/进程级遥测与当前模块进度、OSS 流量增量，续期 60s 租约，拉取 `cancel_jobs`、`drain`、`active_job_limits`（在线热加时） |
| `/api/worker/v1/jobs/lease?wait=20` | `POST` | 空闲时循环 | 20s 长轮询（Master `asyncio.Event` 即时唤醒）；有单返回 `200` + DAG/源码哈希/预签名包 URL/资源限额，无单返回 `204` |
| `/api/worker/v1/jobs/{id}/cache-get` | `POST` | 执行前一次 | 批量查询外部依赖 `cache_key`；命中返回短期 `GET` 预签名 URL（支持 Zstd），未命中返回 Master 签名托管的冷依赖 `.lean` 源码 URL |
| `/api/worker/v1/jobs/{id}/phase` | `POST` | 阶段跃迁时 | 立即上报阶段变更（`fetching_bundle` → `fetching_cache` → `compiling_deps` → `compiling` → **`compiled`** → `replaying`），顺带续期租约；`compiled` 触发 Web 里程碑 Webhook |
| `/api/worker/v1/jobs/{id}/logs` | `POST` | 每 3s + 结束 EOF | 幂等偏移增量追加作业 stdout/stderr 至 `<job_id>.log`（单单上限 `4 MiB`） |
| `/api/worker/v1/jobs/{id}/result` | `POST` | 核验结束 | 上报最终 `verdict`、`manifest`、`metrics` 与候选新产物列表；Master 仅对 `accepted` 产物或官方冷依赖补编产物签发短期 `PUT` 授权 |
| `/api/worker/v1/jobs/{id}/cache-uploaded` | `POST` | 回传完成后 | 通知 Master `HEAD` 校验已上传对象并注册进 `cache_objects` 表，随后解除本地上传 Pin |

---

## 3. 执行管线与五段独立超时预算

Worker 收到 `verify_proof` / `refute` 租约后，按严格隔离的五段预算执行：

```text
[1] fetching_bundle + fetching_cache   <= cache_fetch_timeout_s   -> 超时判 error (cache_fetch_timeout)
[2] compiling_deps (仅 cache miss)      <= dep_compile_timeout_s   -> 超时判 error (dep_compile_timeout)
[3] compiling (用户提交 submission_dag) <= compile_timeout_s       -> 超时判 rejected (compile_timeout)
    └─ 编译全部通过 -> 立刻 POST /phase (phase="compiled") -> Master 推送 Web 里程碑 Webhook
[4] replaying (leck match 独立内核重放) <= replay_timeout_s        -> 超时判 rejected (replay_timeout)
[5] 整单总墙钟硬上限                    <= effective_job_timeout_s -> 超时判 error (job_timeout)
```

> **预编译 `.olean` 快车道**：对于携带预编译 `.olean`（含分段 `.olean.server` / `.olean.private`）的可信提交，Worker 跳过源码重编，先经 `PrecompiledAudit.lean` 完成定理/环境/公理结构审计，再直接交由 `leck match` 独立内核全量重放。

### 为什么冷依赖补编必须与提交编译分开计时？

1. **公平性**：第一个触发主干冷模块补编的提交不应承担官方依赖编译时间，否则会误杀合规证明。
2. **归责准确**：下载超时（`cache_fetch_timeout`）与冷依赖补编失败/OOM/超时（`dep_compile_*`）统一记为 `verdict="error"`；只有用户自身提交导致的编译失败/超时/OOM 或 Leck 核验失败才判 `verdict="rejected"`。
3. **局部自愈**：即使冷依赖补编中途超时/失败，或后续用户提交本身被 `rejected`，冷依赖阶段已成功编出的官方模块 `.olean` 仍会写入宿主机共享缓存并获准上传远端缓存，加速后续作业。

### 推荐档位配额对比（`v4.6.0` 生产模板对齐）

| 参数 | 生产 `statement` | 生产 `standard` | 生产 `grh` |
| --- | --- | --- | --- |
| `cpus` | `4` | `8` | `16` |
| `memory_mb` (+ `zram`) | `16384` (16 GiB) | `32768` (+ 32 GiB zram) | `65536` (+ 32–64 GiB zram) |
| `cache_fetch_timeout_s` | `120s` | `300s` | `1800s` (30m) |
| `dep_compile_timeout_s` | `600s` | `5400s` (90m) | `5400s` (90m) |
| `compile_timeout_s` | `300s` | `7200s` (120m) | `10800s` (180m) |
| `replay_timeout_s` | `300s` | `7200s` (120m) | `10800s` (180m) |
| `statement_timeout_s` | `120s` | `120s` | `120s` |
| `job_timeout_s` | `900s` (15m) | `21600s` (6h) | `28800s` (8h) |
| `fsize_mb` | `512` | `1024` | `1024` |

---

## 4. 编译引擎、缓存架构与资源硬隔离

### 4.1 内容寻址缓存键（`cache_key`）与 Zstd 双模存储

每个模块按拓扑序计算传递确定性哈希（`CACHE_KEY_VERSION = "goldbach-ci-v2-cache-v1"`，固定不可变更）：

```text
cache_key = sha256(
    "goldbach-ci-v2-cache-v1|" + base_snapshot_id + "|" + lean_version + "|"
    + module + "|" + source_sha256 + "|" + ",".join(sorted(direct_import_cache_keys))
)
```

- **统一全量底座**：所有 `standard` / `grh` / `statement` Worker 共享同一份只读全量底座（Mathlib + GRH 基座），按需导入，彻底消除历史双基座缓存分裂。
- **同机共享与防驱逐 Pin**：同宿主机多 Worker 共享 `cache_dir`（原子写 + `0ms` 硬链接复用 + 待上传 Pin 保护 + 后台 LRU 淘汰）。
- **远端 Zstd 压缩与双模解码**：上传 `.olean` 与 `.leck` 缓存包默认采用 Zstd Level-4 压缩，大幅降低 OSS 流量与存储；拉取端同时兼容 `.olean` / `.olean.zst`、分段 `.split` 归档及 `.leck.tar.gz` / `.leck.tar.zst`。

### 4.2 纯 `lean` DAG 并发编译 + `leck v0.5.3` 内核重放

- **编译阶段（`DagCompiler`）**：不启动 `lake`，按 `submission_dag` / `external_dag` 动态维护拓扑入度表，严格执行 `j × t <= cpu_cap`，默认按 **`8j1t → 4j1t → 2j1t → 1j1t`** 纯单线程多进程阶梯调度（兼容用户 `compile_profile` 声明及旧版 `4j2t`/`2j2t`/`8j2t` 别名）。遇 cgroup OOM 或持续 ZRAM 抖动时保留已编完 `.olean` 进度自动降档续编。
- **证明重放（`LeckRunner`）**：调用 `leck match`（`v0.5.3`，内置 `4j1t → 2j1t → 1j1t` 重放 OOM 退避与 `@leck-progress` JSONL 实时逐模块进度流），共享只读基础库快照与 `0ms` 本地记录复用。
- **题面核验（`leck goal` + `goal-env` 快照）**：纯基础库题面优先走 `statement` 档位从共享只读 Mathlib `goal-env` 快照秒级恢复；带社区 `Conjectures.*` 依赖的题面补编依赖后再核验。宿主机通过 `goal-env/.warm.lock`（`fcntl.flock`）与 marker 快路径防止多节点预热惊群。

### 4.3 Linux `systemd-run` 沙箱、ZRAM 气囊与 PSI 抖动护栏

生产环境（`sandbox = "systemd"`）每次调用 `lean` 或 `leck` 均由内核原生瞬态 unit 拉起：
- 非特权用户 `goldbach-sandbox`（`PrivateNetwork=yes`、`ProtectSystem=strict`、精确 `ReadOnlyPaths`/`ReadWritePaths`）。
- **单容器硬限**：`CPUQuota`、`MemoryMax`、`MemorySwapMax`（接入 `zstd zram` 气囊，默认 `32 GiB`）、`LimitSTACK=512 MiB`（Lean `--tstack=400000`，Leck `RUST_MIN_STACK=128 MiB`）、`TasksMax=4096`、`LimitCORE=0`、`LimitFSIZE`。
- **宿主机总护栏（`goldbach-ci-workers.slice` + `zram0 mem_limit`）**：要求满足 **`Slice MemoryMax + zram mem_limit <= 90% 物理内存`**（如 `g9ae` 128G 机配 `MemoryHigh=86G / MemoryMax=92G + zram 24G`；`XUPT` 251G 机配 `MemoryHigh=192G / MemoryMax=204G + zram 32G`），配合每 5 分钟 `goldbach-zram-compact.timer` 回收空洞页，保护 OS 与 Master 永不失联。
- **主动 PSI + Swap 抖动护栏**：轮询单沙箱 cgroup 的 `memory.swap.current` 与 `memory.pressure`（`some avg60`）。仅当同时超过阈值（默认 `>= 16 GiB` 且 `PSI >= 15%`）才计入抖动计时，精准放行静态冷页和短时脉冲：多路持续 `120s` 主动降并发，`1j1t` 持续 `300s` 且无新模块产出则带内存提示中止。

### 4.4 零中断升级与日志持久化

- **混跑版本门控**：Master `lease_next_job` 派发 `check_statement` 时校验 Worker 与 `leck` 最低版本，防止滚动升级期间旧 Worker 误领新能力任务。
- **本地磁盘漂移自动优雅重启**：Worker 启用 `auto_restart_on_upgrade = true` 后，检测本机磁盘 `goldbach_ci/__init__.py` `__version__` 或 `worker.toml` `leck_bin` 变更，跑完当前在途作业后优雅退场交由 systemd 拉起新版。
- **永久日志留存**：`log_retention_days = 0`（默认）永久保留所有作业 `.log` 与 SQLite `jobs` / `job_metrics` 遥测记录。

---

## 5. SQLite WAL 持久化

Master 使用单文件 SQLite（`WAL` + `synchronous=NORMAL` + `busy_timeout=5000`），代码拆分为 `db_schema.py`、`db_jobs.py`、`db_workers.py`、`db_cache.py`、`db_analytics.py`，启动时自动执行幂等列迁移：

1. `jobs`：作业元数据、DAG、状态、细分 `phase` / `phase_detail` / `compiled_at`、租约与归档状态。
2. `job_metrics`：每次终态 attempt 的分阶段耗时（`queue_wait_ms`、`guard_ms`、`cache_fetch_ms`、`dep_compile_ms`、`compile_ms`、`leck_replay_ms`、`total_ms`）、峰值内存（RAM / Swap 分项）、完成率与缓存命中统计。
3. `job_timeout_boosts`：管理员在线加时审计记录。
4. `workers`：节点配置、在线/排空/离线状态、宿主机与 Slice/ZRAM 遥测、OSS 流量统计与当前运行阶段。
5. `cache_objects`：远端对象存储 `.olean` / `leck` 缓存索引、压缩格式与命中计数。
6. `web_outbox`：待投递与已投递的 Web 回调事件队列（指数退避重试）。
7. `kv_state`：轻量键值状态（`current_main_sha`、`target_base_snapshot_id` 等）。
