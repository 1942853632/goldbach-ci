# Goldbach CI v4 (`v4.5.22`) — 系统架构设计

本文档描述 `goldbach-ci`（CI v4）的内部架构、通信协议、五段独立超时模型 + 总硬限、自适应 OOM 降级并发（`8j1t → 4j1t → 2j1t → 1j1t`）、本地与 OSS 同名并排 `.olean` + `.leck.tar.gz` 缓存、`leck v0.4.0` 题面核验与 `goal-env` 快照、Commit SHA Pinning、`zstd zram` + `cgroup v2` 双层资源隔离以及本地漂移自动滚动升级设计。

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
        API["REST API & Vue SPA"]
        Guard["Policy v4 毫秒级预检"]
        Sched["调度器 / 租约回收 / Outbox / Merge Train"]
        DB["SQLite WAL (5+1 表)"]
        Git["bare proof-repo.git (含 Commit Pin)"]
    end

    subgraph Workers["Zero-Git Worker 集群 (纯出站 HTTPS)"]
        WStmt["statement Worker\n(4C / 16G + goal-env)"]
        WGrh["grh Workers\n(16C / 64G+64G zram)"]
        LCache["宿主机共享 LRU 缓存\n(0ms 硬链接 + 只读 Base/Goal-Env)"]
    end

    Web -->|"POST /ci/v4/jobs (multipart)\nGET status/log · POST cancel"| API
    Sched -->|"HMAC-SHA256 Outbox\n/events & /archived"| Web
    Admin -->|"HTTP/HTTPS"| API
    Sched <-->|"轮询 main / 提 PR 合入"| GH
    API <-->|"预签名 URL / 元数据"| Obj

    WStmt -->|"Bearer JWT (7 REST 端点)"| API
    WGrh -->|"Bearer JWT (7 REST 端点)"| API
    WStmt -.->|"短期预签名直传 GET/PUT"| Obj
    WGrh -.->|"短期预签名直传 GET/PUT"| Obj
    WStmt --- LCache
    WGrh --- LCache
```

### 核心设计原则

1. **控制面与执行面彻底解耦**：Web 只感知作业提交、阶段、裁决与归档；Worker 仅面向 Master 通信，无 Git/GitHub 凭据、无 OSS 密钥、无公网入站端口；Master 重启 `< 2s` 且不中断在跑任务。
2. **无状态 Worker 鉴权**：HS256 JWT 内嵌 `sub`（`worker_id`）、`tier`、`trust`、`jti`、`exp`。`v1` 严格拒收 `trust="untrusted"`，支持 5 分钟热接入外部按量/高校支援节点。
3. **单一真相源 + Commit SHA Pinning**：所有允许被外部引用的社区模块必须已合入主干 `main`；作业入队时在 `proof-repo.git` 通过 `refs/goldbach-ci/pins/<sha>`（带内存去重 + `asyncio.to_thread` 异步执行）锁定提交，避免浅克隆推进导致冷源码漂移，任务结束后由 hygiene loop 自动回收 pin。

---

## 2. Worker ↔ Master 7 个 REST 端点

全部要求 `Authorization: Bearer <Worker JWT>`，除 `/heartbeat` 与 `/jobs/lease` 外均校验 `(worker_id, lease_token)` 防脑裂（失效或已被回收的租约返回 `403`）：

| 端点 | 方法 | 频率 / 时机 | 作用 |
| --- | --- | --- | --- |
| `/api/worker/v1/heartbeat` | `POST` | 每 10–15s | 上报宿主机/容器级总遥测（CPU/RAM/Disk）与当前模块进度，续期 60s 租约，拉取 `cancel_jobs`、`drain`、`target_base_snapshot` |
| `/api/worker/v1/jobs/lease?wait=20` | `POST` | 空闲时循环 | 20s 长轮询（Master `asyncio.Event` 即时唤醒）；有单返回 `200` + DAG/源码哈希/预签名包 URL/资源限额，无单返回 `204` |
| `/api/worker/v1/jobs/{id}/cache-get` | `POST` | 执行前一次 | 批量查询外部依赖 `cache_key`；命中返回短期 `GET` 预签名 URL，未命中返回 Master 签名托管的冷依赖 `.lean` 源码 URL |
| `/api/worker/v1/jobs/{id}/phase` | `POST` | 阶段跃迁时 | 立即上报阶段变更（`fetching_bundle` → `fetching_cache` → `compiling_deps` → `compiling` → **`compiled`** → `replaying`），顺带续期租约；`compiled` 触发 Web 里程碑 Webhook |
| `/api/worker/v1/jobs/{id}/logs` | `POST` | 每 3s + 结束 EOF | 幂等偏移增量追加作业 stdout/stderr 至 `<job_id>.log`（单单上限 `4 MiB`） |
| `/api/worker/v1/jobs/{id}/result` | `POST` | 核验结束 | 上报最终 `verdict`、`manifest`、`metrics` 与候选新产物列表；Master 仅对 `accepted` 产物或官方冷依赖补编产物签发短期 `PUT` 授权 |
| `/api/worker/v1/jobs/{id}/cache-uploaded` | `POST` | 回传完成后 | 通知 Master `HEAD` 校验已上传对象并注册进 `cache_objects` 表 |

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

### 为什么冷依赖补编必须与提交编译分开计时？

1. **公平性**：第一个触发主干冷模块补编的提交不应承担官方依赖编译时间，否则会误杀合规证明。
2. **归责准确**：下载超时（`cache_fetch_timeout`）与冷依赖补编失败/OOM/超时（`dep_compile_*`）统一记为 `verdict="error"`；只有用户自身提交导致的编译失败/超时/OOM 或 Leck 核验失败才判 `verdict="rejected"`。
3. **局部自愈**：即使冷依赖补编中途超时/失败，或后续用户提交本身被 `rejected`，冷依赖阶段已成功编出的官方模块 `.olean` 仍会写入宿主机共享缓存并获准上传远端缓存，加速后续作业。

### 推荐档位配额对比（`v4.2.8` 生产对齐）

| 参数 | 生产 `statement` | 生产 `standard` | 生产 `grh` |
| --- | --- | --- | --- |
| `cpus` | `4` | `8` | `16` |
| `memory_mb` (+ `zram`) | `16384` (16 GiB) | `32768` (+ 32 GiB zram) | `65536` (+ 64 GiB zram = 128 GiB) |
| `cache_fetch_timeout_s` | `120s` | `300s` | `300s` |
| `dep_compile_timeout_s` | `600s` | `5400s` (90m) | `5400s` (90m) |
| `compile_timeout_s` | `300s` | `7200s` (120m) | `10800s` (180m) |
| `replay_timeout_s` | `300s` | `7200s` (120m) | `10800s` (180m) |
| `statement_timeout_s` | `120s` | `120s` | `120s` |
| `job_timeout_s` | `900s` (15m) | `21600s` (6h) | `28800s` (8h) |
| `fsize_mb` | `512` | `1024` | `1024` |

---

## 4. 编译引擎、缓存键与资源硬隔离

### 4.1 内容寻址缓存键（`cache_key`）

每个模块按拓扑序计算传递确定性哈希：

```text
cache_key = sha256(
    "v2|" + base_snapshot_id + "|" + lean_version + "|" + module + "|"
    + source_sha256 + "|" + ",".join(sorted(direct_import_cache_keys))
)
```

- **同机共享**：同宿主机上多个 `goldbach-ci-worker@<id>` 共享同一个 `cache_dir`（原子写 + 硬链接/复制 + LRU 清理），冷编一次全机受益。
- **跨机同步**：开启 `cache.remote_sync = true` 时，Master 统一索引 `cache_objects` 并签发 OSS 或 LocalStorage 预签名直传 URL。

### 4.2 纯 `lean` DAG 并发编译 + `leck` 内核重放与题面核验

- **编译阶段（`DagCompiler`）**：不启动 `lake`，按 `submission_dag` / `external_dag` 动态维护拓扑入度表，严格执行 `j × t <= cpu_cap`，默认从 `8j1t` 起步（支持用户通过 `compile_profile` 主动申报 `auto`/`8j1t`/`4j1t`/`2j1t`/`1j1t` 上限）；遇 cgroup OOM 时保留已编完 `.olean` 沿 **`8j1t → 4j1t → 2j1t → 1j1t`** 自动退避续编。用户提交强制 `-DautoImplicit=false -DrelaxedAutoImplicit=false --tstack=400000`；官方历史依赖阶段（`is_dependency_phase=True`）对齐主仓 `lakefile.toml` 编译参数。
- **证明重放（`LeckRunner`）**：调用 `leck verify` / `leck match`（独立 Rust 内核重放器，内置 `4j1t → 2j1t → 1j1t` 重放 OOM 退避），支持共享只读基础库快照与 `0ms` 本地硬链接复用。
- **题面核验（`leck v0.4.0` `leck goal` + `goal-env` 快照）**：纯基础库题面优先走 `statement` 档位从共享只读 Mathlib `goal-env` 快照秒级恢复；带社区 `Conjectures.*` 依赖的题面自动路由到 `grh`/`standard` 补编依赖后再核验。宿主机通过 `goal-env/.warm.lock`（`fcntl.flock`）与 `0ms` marker 快路径防止同机多节点预热惊群。

### 4.3 Linux `systemd-run` 沙箱与 `zstd zram` 双层护栏

生产环境（`sandbox = "systemd"`）每次调用 `lean` 或 `leck` 均由内核原生瞬态 unit 拉起：
- 非特权用户 `goldbach-sandbox`（`PrivateNetwork=yes`、`ProtectSystem=strict`、精确 `ReadOnlyPaths`/`ReadWritePaths`）。
- **单容器硬限**：`CPUQuota`、`MemoryMax`（GRH `64 GiB`）、`MemorySwapMax`（接入 `zstd zram` 气囊，GRH `64 GiB`，单槽总计可扛 **`128 GiB`** 尖峰）、`LimitSTACK=512 MiB`、`TasksMax=4096`、`LimitCORE=0`、`LimitFSIZE`。
- **宿主机总护栏（`goldbach-ci-workers.slice`）**：`MemoryHigh=205G` / `MemoryMax=230G` / `MemorySwapMax=448G`，配合 768 GiB 纯内存 `zstd zram`（实测 ~2.6× 压缩比）与 0B 磁盘 swap 兜底，保护 OS 与 Master 永不失联。
- 触发 cgroup OOM（exit code `137` / `MemoryEvents`）时精确识别并进入退避阶梯，仅在 `1j1t` 仍 OOM 时判 `oom_killed`。

### 4.4 零中断升级与日志持久化（`v4.2.7` / `v4.2.8`）

- **混跑版本门控**：Master `lease_next_job` 派发 `check_statement` 时校验 `worker_version >= 4.2.6` 且 `leck_version >= 0.4.0`，防止滚动升级期间旧 Worker 误领新版题面任务。
- **本地磁盘漂移自动优雅重启**：Worker 启用 `auto_restart_on_upgrade = true` 后，仅检测本机磁盘 `goldbach_ci/__init__.py` `__version__` 或 `worker.toml` `leck_bin` 变更，发现升级后优雅完成在跑任务再交由 systemd 5 秒拉起新版；外部未更新磁盘的支援节点绝不会陷入重启死循环。
- **永久日志留存**：`log_retention_days = 0`（默认）永久保留所有作业 `.log` 与 SQLite `jobs` / `job_metrics` 遥测记录。

---

## 5. SQLite WAL 持久化（5 + 1 表）

Master 使用单文件 SQLite（`WAL` + `synchronous=NORMAL` + `busy_timeout=5000`），启动时自动执行幂等列迁移：

1. `jobs`：作业元数据、DAG、状态、细分 `phase` / `phase_detail` / `compiled_at`、租约与归档状态。
2. `job_metrics`：每次终态 attempt 的分阶段耗时（`queue_wait_ms`、`guard_ms`、`cache_fetch_ms`、`dep_compile_ms`、`compile_ms`、`leck_replay_ms`、`total_ms`）、峰值内存与缓存命中统计。
3. `workers`：节点配置、在线/排空/离线状态、宿主机总遥测与当前运行阶段。
4. `cache_objects`：远端对象存储 `.olean` / `leck` 缓存索引与命中计数。
5. `web_outbox`：待投递与已投递的 Web 回调事件队列（指数退避重试）。
6. `kv_state`：轻量键值状态（`current_main_sha`、`target_base_snapshot_id` 等）。
