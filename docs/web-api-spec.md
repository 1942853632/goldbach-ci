# Goldbach CI v4 — 对外 API 与 Webhook 接口规范（Web 集成指南）

> **适用版本**：`goldbach-ci >= 4.2.16`（`main` 分支）  
> **目标读者**：`goldbach-web` 后端 / 前端改造开发者、CLI / 第三方监控接入方  
> **权威代码来源**：`src/goldbach_ci/shared/protocol.py`、`src/goldbach_ci/master/app.py`、`src/goldbach_ci/shared/policy.py`

---

## 1. 接口总览与鉴权方式

Master 对外暴露三类 HTTP 接口（统一 JSON + UTF-8，时间字段一律 ISO-8601 UTC `Z`）：

| 类别 | 路径前缀 | 鉴权方式 | 用途 |
| --- | --- | --- | --- |
| **Web 控制面接入** | `/ci/v4/*` | `Authorization: Bearer <CI_WEB_TOKEN>` | 提交作业、查询作业详情与实时阶段、增量读取日志、取消作业 |
| **公开状态查询** | `/api/public/v1/status`, `/healthz` | 无需鉴权 | 网站展示集群在线算力、各档位排队数、24h 吞吐与中位耗时 |
| **Master → Web 回调** | `{callback_base}/events`, `{callback_base}/archived` | 请求头 `X-Goldbach-CI-Timestamp` + `X-Goldbach-CI-Signature`（用同一 `CI_WEB_TOKEN` 做 HMAC-SHA256） | 异步可靠推送运行、编译通过里程碑、终态裁决、取消与 GitHub PR 归档结果 |

### 统一错误响应体

所有非 2xx 错误均返回统一结构：

```json
{
  "code": "static_guard_failed",
  "message": "bundle failed static guard (1 violation(s))",
  "details": [
    {
      "code": "file_too_large",
      "file": "lean/Conjectures/Cuts/TaskDemo.lean",
      "message": "file exceeds 131072 bytes"
    }
  ]
}
```

---

## 2. 状态机与细分阶段（`status` × `phase`）

为同时满足 **Web 状态机清晰** 与 **用户界面展示细粒度进度**，CI v4 将作业状态拆分为两层：

- **`status`（主状态）**：`queued` | `running` | `accepted` | `rejected` | `error` | `cancelled`
- **`phase`（执行细分阶段）**：在 `running` 期间实时演进，并在 `GET /ci/v4/jobs/{job_id}` 与 Webhook 中直接返回。

### 完整阶段流转表

| `status` | `phase` | 含义 | 是否触发 `/events` Webhook | Web 推荐前端展示文案 |
| --- | --- | --- | --- | --- |
| `queued` | `queued` | 已通过 Policy v4 预检，正在对应 `tier` 队列排队 | 否（提交接口已同步返回 `202`） | 排队中 |
| `running` | `fetching_bundle` | Worker 已认领，正在下载并校验 `.tar.gz` 证明包 | 是（`event_type="running"`） | 准备环境中 |
| `running` | `fetching_cache` | 查询/下载已合入主干的外部依赖 `.olean` 缓存或冷源码 | 否（查详情可见） | 加载依赖缓存 |
| `running` | `compiling_deps` | 命中外部依赖 Cache Miss，正在冷补编官方前置模块 | 否（查详情可见） | 补编官方依赖 |
| `running` | `compiling` | 正在按拓扑 DAG 并行编译用户提交的 Lean 文件；`phase_detail` 展示如 `3/8 (M03)` | 否（查详情可见） | Lean 编译中 |
| `running` | **`compiled`** | **用户提交 Lean 编译全部通过**，记录 `compiled_at`，即将进入独立内核重放 | **是（`event_type="phase"`）** | **编译通过，等待内核重放** |
| `running` | `replaying` | 正在执行 `leck match` 独立内核重放、公理审计与目标命题匹配 | 否（紧随 `compiled`） | 内核重放核验中 |
| `running` | `checking_statement` | `kind="check_statement"` 命题类型检查中 | 否（认领时已发 `running`） | 命题检查中 |
| `accepted` | `completed` | 内核重放通过，`verdict="accepted"`，附带 `manifest` 与完整 `metrics` | 是（`event_type="completed"`） | 核验通过（等待归档） |
| `rejected` | `completed` | 证明编译失败、目标不匹配、含禁用公理、编译/重放超时或 OOM，`verdict="rejected"` | 是（`event_type="completed"`） | 核验未通过 |
| `error` | `completed` | 基础设施错误、冷依赖补编失败/OOM/超时、下载超时或 Worker 多次断连，`verdict="error"` | 是（`event_type="completed"`） | 系统异常（可重试） |
| `cancelled` | `cancelled` | Web 或管理员主动取消 | 是（`event_type="cancelled"`） | 已取消 |

> **关键设计约定**：
> 1. 一次正常的 `verify_proof` / `refute` 通过流程，Web 共会收到 **3 条** `/events` 回调：`running` → `phase`（`phase="compiled"`）→ `completed`，以及合并入仓后的 **1 条** `/archived` 回调。
> 2. Worker 每 10 秒的心跳**绝不会**触发 Webhook，但心跳会更新 `jobs.phase_detail`（例如 `3/8 (Helper)`），Web 前端可在用户打开详情页时按 3~5 秒间隔轮询 `GET /ci/v4/jobs/{job_id}` 与 `GET /ci/v4/jobs/{job_id}/log`。

---

## 3. Web → Master 接口详述

### 3.1 提交核验作业：`POST /ci/v4/jobs`

- **Content-Type**：`multipart/form-data`
- **鉴权**：`Authorization: Bearer <CI_WEB_TOKEN>`
- **表单字段**：
  - `meta`（必填，string）：JSON 字符串，结构见下方 `JobSubmitMeta`。
  - `bundle`（`kind` 为 `verify_proof` 或 `refute` 时必填，file）：标准 `.tar.gz` 证明压缩包二进制流（最大 `20 MiB`，解包后源码总计 `<= 16 MiB`）。`kind="check_statement"` 时可省略。

#### `meta` JSON 字段说明

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `job_id` | string (4..128) | 是 | 全局唯一幂等键（如 `sub-20261207-a1b2c3`）。相同 `job_id` 重复提交直接返回 `200 OK` 与已有作业信息 |
| `task_id` | string | 是 | 平台题目/Gap ID（如 `L-goldbach-cut-001`） |
| `kind` | enum | 是 | `"verify_proof"` \| `"check_statement"` \| `"refute"` |
| `tier` | string | 否 | 目标资源档位，默认 `"standard"`，可选 `"grh"` / `"statement"`（必须存在于 Master `[tiers.*]`） |
| `compile_profile` | string \| null | 否 | 可选并发档位上限：`auto` / `8j1t` / `4j1t` / `2j1t` / `1j1t`（旧客户端传入的 `8j2t`/`4j2t`/`2j2t` 会自动归一化为对应 `1t` 档位） |
| `bundle_profile` | enum | 否 | Web 根据投稿令牌权限选定 `standard`、`extended` 或 `admin`。缺省为 `standard`。此字段独立于资源档位与队列优先级。 |
| `extra_compile_timeout_s` | int (`>=0`) | 否 | 可选编译超时延长秒数（仅 `verify_proof` / `refute`，默认 `0`；受 CI `max_compile_timeout_s` 硬顶约束） |
| `extra_replay_timeout_s` | int (`>=0`) | 否 | 可选内核重放超时延长秒数（仅 `verify_proof` / `refute`，默认 `0`；受 CI `max_replay_timeout_s` 硬顶约束） |
| `timeout_boost_reason` | string | 否 | 可选审计备注（最大 256 字符，如 `points_redemption:200pts`） |
| `module` | string | 是 | 入口 Lean 模块名（如 `Conjectures.Cuts.TaskDemo`） |
| `entry_file` | string \| null | 否 | 入口文件相对路径（如 `lean/Conjectures/Cuts/TaskDemo.lean`），缺省按 `module` 推导 |
| `frozen_statement` | string | 是 | 平台冻结的目标命题文本（`refute` 类型仍传原命题，Worker 自动包装 `¬ (...)`） |
| `statement_sha256` | string (64 hex) | 是 | `frozen_statement` UTF-8 字节的 SHA-256（防传输篡改） |
| `statement_imports` | string[] | 否 | 题面依赖的前置 `import` 列表（`check_statement`、`verify_proof`、`refute` 均支持；若含非基线已验证模块，Worker 会先经 `leck goal` 冻结 `goal_id` 再核对） |
| `bundle_sha256` | string \| null | 否 | `.tar.gz` 原始字节 SHA-256，提供时 Master 强校验 |
| `submitter` | string | 是 | 提交者 GitHub 用户名（用于 Merge Train `Co-authored-by` 归属） |
| `submitter_github_id` | int \| null | 否 | 提交者 GitHub 数字 UID（推荐传入，避免 Master 再查 GitHub API 获取 noreply 邮箱） |
| `submitted_at` | datetime (ISO-8601) | 是 | Web 受理提交的时间（UTC） |
| `model` | string | 否 | 生成证明的 AI 模型名（写入归档 commit trailer） |
| `harness` | string | 否 | 使用的 Agent/CLI 框架名 |
| `harness_version` | string | 否 | 框架版本 |
| `callback_url` | string \| null | 否 | 覆盖 Master 默认 `web_callback_base_url` 的回调前缀（不要带 `/events`） |

#### 响应

- **`202 Accepted`**：新建入队成功。
- **`200 OK`**：幂等重入（相同 `job_id` 已存在）。
- **`413 Payload Too Large`**：压缩后的 `bundle` 超过档位上限，`standard` 为 20 MiB，`extended` 和 `admin` 为 24 MiB。
- **`422 Unprocessable Entity`**：`meta` 格式错误、`tier` 不存在、SHA-256 不匹配或未通过 Policy v4 静态预检。

```json
{
  "job_id": "job-e2e-001",
  "status": "queued",
  "phase": "queued",
  "tier": "standard",
  "bundle_sha256": "e3b0c442...",
  "file_count": 2,
  "external_imports": ["Conjectures.Goldbach.ExtLemma"],
  "guard_ms": 4,
  "queued_at": "2026-12-07T08:30:00Z"
}
```

#### Policy v4 入口静态预检规则（Master `<10ms` 同步拒绝）

1. 压缩包必须为合法 `.tar.gz`，无路径穿越、无符号链接，仅包含 `lean/Conjectures/**` 下的 `.lean` 文件。
2. `standard` 最多 128 个文件、单文件 128 KiB、源码总计 16 MiB、解包后 tar 18 MiB。`extended` 取消文件数上限，保留 128 KiB 单文件上限。`admin` 也取消独立单文件上限。两个扩展档的解包后 tar 最多 20 MiB，包含头部和填充。目录嵌套深度最多 3 层。
3. 路径与模块段名严格符合 `^[A-Z][A-Za-z0-9]*$`，UTF-8 编码且仅允许 LF 换行（禁止 CRLF）。
4. 禁止禁用词（`sorry`、`admit`、`axiom`、`opaque`、`unsafe`、`implemented_by`、`extern`、`native_decide`、`set_option debug.`、`#eval`、`#print` 等）及以 `add_` 开头的非规范声明。
5. 入口模块必须存在，提交内部 `import` 构成无环 DAG 且所有文件必须从入口可达（无孤岛文件）。
6. 外部 `Conjectures.*` 依赖必须**全部已合入主干 `main` 分支**，且传递闭包大小 `<= 1024`。

---

### 3.2 查询作业详情与实时阶段：`GET /ci/v4/jobs/{job_id}`

- **鉴权**：`Authorization: Bearer <CI_WEB_INGEST_TOKEN>`
- **响应**：`200 OK`（`JobDetailResponse`）或 `404 Not Found`。

```json
{
  "job_id": "job-e2e-001",
  "task_id": "L-goldbach-cut-demo",
  "kind": "verify_proof",
  "tier": "standard",
  "module": "Conjectures.Cuts.TaskDemo",
  "entry_file": "lean/Conjectures/Cuts/TaskDemo.lean",
  "submitter": "alice",
  "submitter_github_id": 12345678,
  "submitted_at": "2026-12-07T08:30:00Z",
  "model": "gemini-4-neon",
  "harness": "t3-code",
  "harness_version": "1.0",
  "status": "accepted",
  "phase": "completed",
  "phase_detail": "accepted",
  "phase_updated_at": "2026-12-07T08:31:12Z",
  "compiled_at": "2026-12-07T08:30:55Z",
  "verdict": "accepted",
  "error_code": null,
  "diagnostic": "",
  "worker_id": "std-1",
  "attempt": 1,
  "file_count": 2,
  "log_bytes": 1842,
  "archive_status": "pending",
  "archive_pr_url": null,
  "archive_commit_sha": null,
  "archive_error": null,
  "manifest": {
    "module": "Conjectures.Cuts.TaskDemo",
    "theorem": "Conjectures.Cuts.TaskDemo",
    "axioms": ["Classical.choice", "Quot.sound", "propext"],
    "rests_on": [],
    "defs": [],
    "entry_sha256": "...",
    "files_sha256": {
      "lean/Conjectures/Cuts/TaskDemo.lean": "..."
    }
  },
  "metrics": {
    "queue_wait_ms": 120,
    "guard_ms": 4,
    "cache_fetch_ms": 380,
    "dep_compile_ms": 4200,
    "compile_ms": 11500,
    "leck_replay_ms": 8100,
    "total_ms": 24300,
    "file_count": 2,
    "olean_total_mb": 1.45,
    "peak_mem_mb": 3420.5,
    "peak_ram_mb": 3420.5,
    "peak_swap_mb": 0.0,
    "cache_hits": 0,
    "cache_misses": 1,
    "dep_rebuilt_count": 1,
    "observed_sandbox_cpu_usec": 18420000,
    "compile_modules_total": 2,
    "compile_modules_done": 2,
    "compile_bytes_total": 4096,
    "compile_bytes_done": 4096,
    "compile_completion_ratio": 1.0,
    "compile_backoff_steps": 0,
    "compile_final_profile": "2j1t",
    "replay_modules_total": 2,
    "replay_modules_done": 2,
    "replay_bytes_total": 4096,
    "replay_bytes_done": 4096,
    "replay_completion_ratio": 1.0,
    "replay_backoff_steps": 0,
    "replay_final_profile": "2j1t",
    "failure_phase": null
  },
  "submission_dag": {
    "Conjectures.Cuts.TaskDemo": ["Conjectures.Cuts.TaskDemo.M01"],
    "Conjectures.Cuts.TaskDemo.M01": []
  },
  "external_dag": {
    "Conjectures.Goldbach.ExtLemma": []
  },
  "created_at": "2026-12-07T08:30:00Z",
  "started_at": "2026-12-07T08:30:01Z",
  "finished_at": "2026-12-07T08:31:12Z"
}
```

---

### 3.3 增量读取作业日志：`GET /ci/v4/jobs/{job_id}/log`

- **鉴权**：`Authorization: Bearer <CI_WEB_INGEST_TOKEN>`
- **Query 参数**：
  - `offset`（默认 `0`）：上次读到的字节偏移。
  - `limit`（默认 `131072`，最大 `524288`）：单次最大读取字节数。
- **响应**（`200 OK`）：

```json
{
  "job_id": "job-e2e-001",
  "offset": 0,
  "next_offset": 1842,
  "total_bytes": 1842,
  "content": "=== Goldbach CI v4 Job job-e2e-001 ...\n[1/2] OK ...\n[PHASE] COMPILED ...\n[LECK] ACCEPTED ...\n",
  "finished": true
}
```

> 当 `finished == false` 时，前端可携带 `offset = next_offset` 持续增量拉取，直到 `finished == true` 且 `next_offset == total_bytes`。

---

### 3.4 取消作业：`POST /ci/v4/jobs/{job_id}/cancel`

- **鉴权**：`Authorization: Bearer <CI_WEB_INGEST_TOKEN>`
- **请求体**：`{"reason": "superseded_by_new_submission"}`
- **响应**（`200 OK`）：

```json
{
  "job_id": "job-e2e-001",
  "status": "cancelled",
  "phase": "cancelled",
  "cancelled": true
}
```

> 若作业已处于终态，`cancelled` 为 `false`，不会覆盖既有终态。若作业正在运行，Master 会在下一次 Worker 心跳（`<=10s`）或下一次 `/phase` 调用中通知 Worker 立即终止沙箱子进程。

---

### 3.4b 超时延长策略查询与动态加时（极简秒数控制面）

CI 仅负责执行资源硬顶与并发护栏（不感知积分/计费逻辑），对外提供以下接口：

- **`GET /ci/v4/policy/timeout-boost`**（Web 鉴权）与 **`GET /api/public/v1/policy/timeout-boost`**（公开只读）：返回 `enabled`、`max_compile_timeout_s`（默认 `28800`）、`max_replay_timeout_s`（默认 `28800`）、并发配额及各档位基础预算与剩余可加秒数。
- **`POST /ci/v4/jobs/{job_id}/timeout-boost`**（Web 鉴权，管理员侧同构接口为 `POST /api/admin/v1/jobs/{job_id}/timeout-boost`）：支持对**排队中或运行中**的 `verify_proof` / `refute` 作业追加编译/重放秒数（运行中任务经 Worker 心跳热续命，无需重启）：
  - 请求体：`{"add_compile_timeout_s": 0, "add_replay_timeout_s": 3600, "reason": "...", "idempotency_key": "redeem-123"}`（亦可用 `extra_*_timeout_s` 绝对覆盖；`idempotency_key` 保证幂等不重复叠加）。
  - 护栏：终态返回 `409 job_already_terminal`；已进入 `compiled` / `replaying` 再追加编译时长返回 `409 compile_phase_already_passed`；超硬顶或缩减运行中预算返回 `422`。
- **`PATCH / DELETE /api/admin/v1/tiers/{tier}/timeouts`**（Admin 鉴权）：热修改或恢复各档位默认超时（持久化在 `kv_state`），对新派发作业立即生效。

---

### 3.5 公开集群状态：`GET /api/public/v1/status`

无需鉴权，适合首页/研究台展示实时队列深度与在线节点数：

```json
{
  "service_version": "4.2.15",
  "current_main_sha": "a1b2c3d4...",
  "target_base_snapshot_id": "snap-20261207...",
  "tiers": [
    {"tier": "standard", "workers_online": 8, "workers_busy": 3, "jobs_queued": 2, "jobs_running": 3},
    {"tier": "grh",    "workers_online": 2, "workers_busy": 1, "jobs_queued": 0, "jobs_running": 1}
  ],
  "jobs_24h_total": 142,
  "jobs_24h_accepted": 96,
  "jobs_24h_rejected": 44,
  "jobs_24h_error": 2,
  "median_total_ms_24h": 18400,
  "updated_at": "2026-12-07T08:35:00Z"
}
```

---

## 4. Master → Web Webhook 回调规范

Master 通过 SQLite 持久化表 `web_outbox` 异步投递回调，失败按指数退避（`2s → 4s → ... → 600s`）自动重试直至 Web 返回 `2xx`。

### 4.1 请求头与 HMAC-SHA256 验签

每次回调携带：
- `Content-Type: application/json`
- `X-Goldbach-CI-Timestamp`: Unix 秒级整数时间戳（建议 Web 校验 `abs(now - ts) <= 300` 防重放）
- `X-Goldbach-CI-Signature`: `sha256=<hex_digest>`

签名原文构造方式：

```text
"{timestamp}.".encode("ascii") + raw_request_body_bytes
```

#### Python 验签参考实现（可直接复制到 `goldbach-web`）

```python
import hashlib
import hmac
import time


def verify_ci_v4_webhook(
    secret: str,
    timestamp_header: str,
    signature_header: str,
    raw_body: bytes,
    *,
    max_skew_s: int = 300,
) -> bool:
    try:
        ts = int(timestamp_header)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts) > max_skew_s:
        return False
    if not signature_header.startswith("sha256="):
        return False
    mac = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("ascii") + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={mac}", signature_header)
```

### 4.2 作业状态与里程碑回调：`POST {callback_base}/events`

```json
{
  "event_id": "9f8e7d6c5b4a3210...",
  "event_type": "phase",
  "job_id": "job-e2e-001",
  "task_id": "L-goldbach-cut-demo",
  "attempt": 1,
  "status": "running",
  "phase": "compiled",
  "phase_detail": "compiled 2/2 modules in 11.50s",
  "compiled_at": "2026-12-07T08:30:55Z",
  "verdict": null,
  "error_code": null,
  "diagnostic": "",
  "manifest": null,
  "metrics": {
    "queue_wait_ms": 0,
    "guard_ms": 0,
    "cache_fetch_ms": 380,
    "dep_compile_ms": 4200,
    "compile_ms": 11500,
    "leck_replay_ms": 0,
    "total_ms": 0,
    "file_count": 2,
    "olean_total_mb": 0.0,
    "peak_mem_mb": 3420.5,
    "cache_hits": 0,
    "cache_misses": 0,
    "dep_rebuilt_count": 0
  },
  "trust_level": "trusted",
  "worker_id": "std-1",
  "occurred_at": "2026-12-07T08:30:55Z"
}
```

- `event_type` 取值：`"running"` | `"phase"` | `"completed"` | `"cancelled"`。
- **幂等去重**：Web 必须按 `event_id` 幂等去重，且按 `(job_id, attempt)` 与状态单调性防止乱序覆盖（终态 `accepted`/`rejected`/`error`/`cancelled` 不应被延迟到达的 `running`/`phase` 覆盖）。
- **态势感知指标（`metrics`，均向后兼容可为 `null`）**：
  - `compile_modules_done` / `compile_modules_total`、`compile_bytes_done` / `compile_bytes_total`、`compile_completion_ratio`：编译阶段完成度，采用防空文件填充的 `min(done_modules / total_modules, done_bytes / total_bytes)`。
  - `compile_backoff_steps`、`compile_final_profile`（如 `"1j1t"`）：编译阶段 OOM 降级次数与最终并发档位。
  - `replay_modules_done` / `replay_modules_total`、`replay_bytes_done` / `replay_bytes_total`、`replay_completion_ratio`、`replay_backoff_steps`、`replay_final_profile`：`leck` 重放阶段同构进度与降级遥测（无 `--progress jsonl` 支持时失败场景 `replay_modules_done` / `replay_completion_ratio` 为 `null`）。
  - `peak_ram_mb` / `peak_swap_mb`：沙箱物理 RAM 与 ZRAM 峰值拆分。
  - `failure_phase`：非 `accepted` 终态时的中止阶段（`fetching_bundle` / `fetching_cache` / `compiling_deps` / `compiling` / `replaying` / `checking_statement`），可用于精确区分编译阶段与重放阶段的 `oom_killed`。

### 4.3 Merge Train 归档回调：`POST {callback_base}/archived`

```json
{
  "event_id": "1a2b3c4d...",
  "job_id": "job-e2e-001",
  "task_id": "L-goldbach-cut-demo",
  "module": "Conjectures.Cuts.TaskDemo",
  "archive_status": "archived",
  "commit_sha": "7c8d9e0f...",
  "pr_url": "https://github.com/Goldbach-Proofs/GBPF-DepRebuild/pull/128",
  "pr_number": 128,
  "error": null,
  "archived_at": "2026-12-07T08:33:00Z"
}
```

- `archive_status` 为 `"archived"`（已提交/合并到主仓）或 `"conflict"`（合并冲突或打包异常，详见 `error`）。

---

## 5. 标准 `error_code` 速查表

| `error_code` | 对应 `verdict` | 触发阶段 | 含义与 Web 建议处理 |
| --- | --- | --- | --- |
| `cache_fetch_timeout` | `error` | 下载压缩包/缓存/冷源码 | 超过 `cache_fetch_timeout_s`，建议允许一键重试 |
| `bundle_corrupted` | `error` | 下载压缩包 | SHA-256 校验失败，可重试 |
| `bundle_unpack_error` | `rejected` | 解包压缩包 | 压缩包结构异常 |
| `dep_compile_timeout` | `error` | 冷补编官方外部依赖 | 超过 `dep_compile_timeout_s`，**不归责用户**，可重试或改派 `grh` |
| `dep_compile_oom` | `error` | 冷补编官方外部依赖 | 官方依赖在该档位 OOM，**不归责用户** |
| `dep_compile_error` / `dep_compile_failed` | `error` | 冷补编官方外部依赖 | 主干依赖编译异常，**不归责用户**，需通知平台运维 |
| `source_revision_unavailable` | `error` | 下载锁定提交冷源码 | 锁定提交 SHA 对应的主干源码不可用或校验不匹配，可重试 |
| `compile_error` | `rejected` | 用户提交 Lean 编译 | Lean 语法/类型/证明错误，展示 `diagnostic` 与日志 |
| `compile_timeout` | `rejected` | 用户提交 Lean 编译 | 超出该档位 `compile_timeout_s` |
| `oom_killed` | `rejected` | 提交编译或 Leck 重放 | 超出该档位 `memory_mb` cgroup 硬墙（引导用户优化或选 `grh`） |
| `replay_timeout` | `rejected` | Leck 独立内核重放 | 超出该档位 `replay_timeout_s` |
| `goal_mismatch` | `rejected` | Leck 独立内核重放 | 最终定理类型与 `frozen_statement` 不一致 |
| `axiom_forbidden` | `rejected` | Leck 独立内核重放 | 使用了除 `propext` / `Classical.choice` / `Quot.sound` 外的公理 |
| `leck_failed` | `rejected` / `error` | Leck 独立内核重放 | `leck` 返回非 0 退出码 |
| `statement_type_error` | `rejected` | `check_statement` | `leck goal` 题面语法或类型检查未通过 |
| `statement_timeout` / `statement_oom` | `error` | `check_statement` | 题面核验超出 `statement_timeout_s` 或内存上限 |
| `statement_resource_exhausted` / `statement_import_error` | `error` | `check_statement` | `leck goal` 展开资源耗尽或导入解析异常 |
| `job_timeout` | `error` | 整单总墙钟超限 | 触发 `job_timeout_s` 总兜底上限 |
| `worker_lease_expired` | `error` | 租约回收 | Worker 多次失联超过 `max_attempts`，可重新提交 |
| `cancelled` | `error` / `cancelled` | 任意阶段 | 被 Web 或管理员取消 |

---

## 6. `goldbach-web` 改造对接清单

1. **环境变量配置**：Web 侧只需签发并共享 **1 个 `CI_WEB_TOKEN`**（以及 Master 地址 `CI_BASE_URL`），同时用于调用 `/ci/v4/*` 的 Bearer 鉴权和校验 Master 回调的 HMAC-SHA256 签名（如需拆分也可在 Master 侧单独覆写 `CI_WEB_INGEST_TOKEN` / `CI_WEB_CALLBACK_SECRET`）。
2. **提交改造**：将单文件/目录打包为规范 `.tar.gz`（根路径 `lean/Conjectures/...`），以 `multipart/form-data` 提交至 `POST /ci/v4/jobs`，直接透传 `422` 中的 Policy v4 `details` 给用户/CLI。
3. **回调端点实现**：新增 `POST /api/v1/ci-v4/events` 与 `POST /api/v1/ci-v4/archived`，接入第 4.1 节 HMAC-SHA256 验签与 `event_id` 幂等去重；根据 `phase="compiled"` 更新前端进度条至“编译通过，内核重放中”，根据 `event_type="completed"` 写入裁决与 `manifest`。
4. **详情页轮询与日志流**：作业运行中按需代理 `GET /ci/v4/jobs/{job_id}` 与 `GET /ci/v4/jobs/{job_id}/log?offset=...`，向用户实时呈现细分阶段与编译日志。
5. **移除旧路径**：不再向 Worker 暴露 `/api/v1/worker/*`，不再维护 `overlay_proofs` 逻辑。
