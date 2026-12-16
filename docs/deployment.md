# Goldbach CI v4 (`4.6.0`) — 生产部署、可控超售扩容与运维交接指南

本指南面向生产运维与交接，完整覆盖：
1. **全新生产部署**（Master + 多实例 `standard` / `grh` / `statement` Worker + 阿里云 OSS + Nginx TLS + GitHub Merge Train）
2. **宿主机平衡内存护栏与 ZRAM 气囊实践**（`Slice MemoryMax + zram mem_limit <= 90% RAM` + 5m `zram-compact` + PSI/Swap 抖动护栏 + 禁用 `apport`）
3. **公网监控面板映射（`https://monitor.goldbach.tech/`）、日常无感滚动升级与生产排障**

> 如需单机无 OSS 小机冒烟，将模板换为 [deploy/master.smoke.toml.example](../deploy/master.smoke.toml.example) 即可。

---

## 1. 环境前置条件

| 节点角色 | 必需组件 | 说明 |
| --- | --- | --- |
| **Master** | Linux (systemd)、`uv`（自动安装 Python 3.14）、`git`、Nginx（生产 TLS） | 无需安装 Node.js、Lean、Docker 或 Jenkins |
| **Worker** | Linux (cgroup v2 + systemd)、`uv`、`lean` `v4.36.0`、`leck` / `leck-worker` (`>= 0.5.3`)、统一全量只读 Base 快照目录 | 无需 Git/GitHub Token、OSS AK/SK 或 Node.js |

部署前核对宿主机基础环境：

```bash
stat -fc %T /sys/fs/cgroup     # 期望输出: cgroup2fs
lean --version                 # 期望包含: 4.36.0
leck --version                 # 期望 >= 0.5.3
leck goal --help               # 期望支持 `leck goal` 与 `leck goal warm`
command -v leck-worker
```

---

## 2. 初始化代码与宿主目录（Master / Worker 通用）

```bash
sudo mkdir -p /opt/goldbach-ci-v4
sudo git clone https://github.com/Goldbach-Proofs/goldbach-ci.git /opt/goldbach-ci-v4
cd /opt/goldbach-ci-v4
sudo bash scripts/bootstrap.sh all    # 纯 Master 可传 master，纯 Worker 可传 worker
```

`bootstrap.sh` 会自动完成：
- 安装 `uv`（若缺失）并执行 `uv sync --frozen` 创建 `/opt/goldbach-ci-v4/.venv`（Python 3.14）；
- 创建配置与运行时目录：`/etc/goldbach-ci-v4/workers`、`/var/lib/goldbach-ci-v4/{logs,storage,work,cache,base,goal-env}`；
- 创建无登录沙箱用户 `goldbach-sandbox`，并预建 `/var/lib/goldbach-ci-v4/cache/leck/{records,objects}`（设置 `0777` 权限以兼容 `root` Worker 与 `goldbach-sandbox` `leck` 双向读写）；`/var/lib/goldbach-ci-v4/goal-env` 保持 `root:root 0755`，由宿主机 Worker 启动时预热 Mathlib 环境快照并只读挂载给题面沙箱。

安装 systemd 服务单元：

```bash
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-ci-master.service /etc/systemd/system/
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-ci-worker@.service /etc/systemd/system/
sudo systemctl daemon-reload
```

---

## 3. 准备统一全量只读底座（Mathlib + GRH）

每个 Worker 宿主机需在 `/var/lib/goldbach-ci-v4/base/lean` 下放置锁定版本 `v4.36.0` 的统一只读底座（由同机所有 `statement` / `standard` / `grh` Worker 共享，消除历史双底座分裂）：

```text
/var/lib/goldbach-ci-v4/base/
├── BASELINE_IDENTITY                      # 可选，跨机一致的基线标识
└── lean/
    ├── lean-toolchain                     # leanprover/lean4:v4.36.0
    ├── lakefile.toml
    ├── lake-manifest.json
    └── .lake/
        ├── build/lib/lean/                # Main, Statements, Lib/*, New/*, ResearchSupport/*
        └── packages/                      # Mathlib 及全部依赖 .olean
```

确保 `goldbach-sandbox` 对 `/var/lib/goldbach-ci-v4/base` 全树具备可读权限（目录 `0755`、文件 `0644`）。

---

## 4. 部署 Master 节点

### 4.1 准备配置与密钥

```bash
sudo cp /opt/goldbach-ci-v4/deploy/master.prod.toml.example /etc/goldbach-ci-v4/master.toml
sudo cp /opt/goldbach-ci-v4/deploy/master.env.example       /etc/goldbach-ci-v4/master.env
sudo chmod 600 /etc/goldbach-ci-v4/master.env
```

核对 `/etc/goldbach-ci-v4/master.toml` 关键配置：
- `public_url`：对外可访问地址（如 `https://ci.goldbach.tech`）
- `web_callback_base_url`：Web 接收回调地址（如 `https://www.goldbach.tech/web/ci-v4`）
- `[storage]`：`backend = "oss"`、`oss_bucket`、`oss_endpoint`（阿里云杭州同地域机房使用内网 Endpoint `https://oss-cn-hangzhou-internal.aliyuncs.com` 免流量费；跨机房 Worker 可单独配置 `oss_use_internal = false`）、`oss_prefix = "maintenance/goldbach-main/ci-v4"`
- `[cache]`：`remote_sync = true`、`max_artifact_upload_mb = 1024`
- `[github_sync]`：`enabled = true`、`repo = "CGandGameEngineLearner/goldbach-proofs"`、`target_branch = "main"`、`dry_run = false`

**五段独立超时预算与资源配额（`v4.6.0` 生产标准，已与 Web 站内公告及 CLI 提示对齐）**：

| 档位 | CPU / RAM | `cache_fetch` | `dep_compile` | `compile` | `replay` | `statement` | `job_timeout` | `fsize_mb` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `statement` | `4C / 16G` | `120s` (2m) | `600s` (10m) | `300s` (5m) | `300s` (5m) | `120s` (2m) | `900s` (15m) | `512 MiB` |
| `standard` | `8C / 32G` | `300s` (5m) | `5400s` (90m) | `7200s` (120m) | `7200s` (120m) | `120s` (2m) | `21600s` (360m) | `1024 MiB` |
| `grh` | `16C / 64G` | `1800s` (30m) | `5400s` (90m) | `10800s` (180m) | `10800s` (180m) | `120s` (2m) | `28800s` (480m) | `1024 MiB` |

> **题面核验（`check_statement`）路由与执行约定**：
> - **按实际依赖自动分档**：纯基础库（如 `Mathlib` / `ResearchSupport.Defs`）优先走 `statement`（无在线节点时回落 `grh` 或 `standard`）；带普通社区依赖（`Conjectures.*` 且不传递导入 GRH）走 `standard`（若开启 `route_all_to_grh = true` 则统一走 `grh`）；直接或间接导入 GRH 基础库（`Main` / `Statements` / `Lib.*` / `New.*`）走 `grh`；
> - **提交 SHA 锁定回源**：入队时记录 `target_main_sha` 并在本地 bare 镜像保留 `refs/goldbach-ci/pins/<sha>`，直至关联作业终态后再由清理循环回收；
> - **Leck 题面核验与只读快照**：统一调用 `leck goal`（推荐 `>= v0.5.3`），宿主机启动时自动将纯 Mathlib 环境预热到 `/var/lib/goldbach-ci-v4/goal-env`（`root:root 0755`），题面沙箱严格以只读方式挂载；新版 `leck` 与 `leck-worker` 按版本目录并存安装，切流时不覆盖在途作业使用的旧二进制。

> **沙箱内核级硬限（内置，无需手配）**：
> - **512 MiB 栈上限**：`systemd-run` 显式设置 `LimitSTACK=536870912`，Lean 统一传入 `--tstack=400000`，Leck 内核重放统一注入 `RUST_MIN_STACK=134217728`；
> - **线程与核心转储上限**：`TasksMax=4096` + `LimitCORE=0`。

在 `/etc/goldbach-ci-v4/master.env`（`chmod 600`）填入密钥：
- `CI_WEB_TOKEN`（必填，>= 16 字符）：与 `goldbach-web` 约定的唯一共享密钥（入站 Bearer 鉴权 + 出站回调 HMAC-SHA256 签名）
- `CI_ADMIN_TOKEN`（可选，>= 8 字符）：`/admin` 面板登录密码（留空首次启动自动生成至 `/var/lib/goldbach-ci-v4/.admin_token`）
- `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET`（开启 OSS 且未挂 ECS RAM Role 时必填）
- `CI_JWT_SECRET`：**无需手配**，首次启动自动生成并持久化在 `/var/lib/goldbach-ci-v4/.jwt_secret`（`0600`）
- **GitHub 归档/合入认证**：在 `/etc/goldbach-ci-v4/master.toml` 的 `[github_sync]` 段配置 `app_id`、`installation_id` 与 `private_key_path = "/etc/goldbach-ci/github-app.pem"`（自动换取短时 installation token，无需静态 PAT）

### 4.2 启动前自检与拉起 Master

```bash
set -a && source /etc/goldbach-ci-v4/master.env && set +a
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci master check-config --config /etc/goldbach-ci-v4/master.toml

sudo systemctl enable --now goldbach-ci-master
sudo systemctl status goldbach-ci-master --no-pager
curl -s http://127.0.0.1:8780/healthz
```

### 4.3 配置 Nginx HTTPS 反向代理与公网监控面板

- **控制面与跨机 Worker 反代**：参考 [deploy/nginx.conf.example](../deploy/nginx.conf.example)（`client_max_body_size 1024M;`、`proxy_request_buffering off;`、`proxy_read_timeout 65s;` 兼容长轮询 `lease?wait=20`）。
- **公网状态与管理面板（`https://monitor.goldbach.tech/`）**：参考 [deploy/nginx.monitor.conf.example](../deploy/nginx.monitor.conf.example)：
  - `/`、`/admin`、`/assets/`、`/api/public/v1/status` 反代至 Master；
  - `/api/admin/v1/` 开放 `GET/POST/HEAD`（由 FastAPI 强制校验 Bearer `CI_ADMIN_TOKEN`）；
  - **显式对 `/ci/`、`/api/worker/`、`/api/storage/`、`/metrics` 返回 `404`**，确保内部提交、Worker 协议与 Prometheus 指标绝不暴露到公网监控域名。

---

## 5. 部署与扩容 Worker 节点

### 5.1 配置公共 `worker.toml`

```bash
sudo cp /opt/goldbach-ci-v4/deploy/worker.toml.example /etc/goldbach-ci-v4/worker.toml
```

核心默认行为（详见 [deploy/worker.toml.example](../deploy/worker.toml.example)）：
- **本地共享缓存并排布局**：同机所有 Worker 共享 `/var/lib/goldbach-ci-v4/cache`，`olean/{cache_key}.olean` 与 `{cache_key}.leck.tar.{gz,zst}` 同名并排存放，`leck/{records,objects}` 为 Leck 独立活动存储；远端上传默认 Zstd Level-4（`olean_zstd_level = 4`、`leck_zstd_level = 4`）。
- **自适应并发与 OOM / PSI+Swap 抖动阶梯降级**：默认 `max_parallel_modules = 8`、`oom_backoff_ladder = [[8,1], [4,1], [2,1], [1,1]]`、`leck_oom_backoff_ladder = [[4,1], [2,1], [1,1]]`。开启 `thrash_watch_enabled = true` 后，若单沙箱同时满足 `swap >= 16 GiB` 且 `PSI some avg60 >= 15%`，持续 `120s` 主动降并发、`1j1t` 持续 `300s` 无产出则带内存提示中止。

### 5.2 签发无状态 Worker JWT

可通过 `/admin` 面板（`JWT 签发` 页签）或 Master CLI 签发：

```bash
set -a && source /etc/goldbach-ci-v4/master.env && set +a

# standard 节点
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci master issue-token \
  --config /etc/goldbach-ci-v4/master.toml \
  --worker-id std-1 --tier standard --trust trusted --days 180 \
  | sudo tee /etc/goldbach-ci-v4/workers/std-1.env >/dev/null

# grh 节点
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci master issue-token \
  --config /etc/goldbach-ci-v4/master.toml \
  --worker-id grh-1 --tier grh --trust trusted --days 180 \
  | sudo tee /etc/goldbach-ci-v4/workers/grh-1.env >/dev/null

sudo chmod 600 /etc/goldbach-ci-v4/workers/*.env
```

> 若系统 `lean` / `leck` 位于非标准路径，可在 `/etc/goldbach-ci-v4/worker.toml` 写绝对路径（如 `/opt/goldbach-toolchains/leck-v0.5.3/bin/leck`）。

### 5.3 Worker 自检与拉起待命

```bash
set -a && source /etc/goldbach-ci-v4/workers/std-1.env && set +a
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci worker check --config /etc/goldbach-ci-v4/worker.toml

sudo systemctl enable --now goldbach-ci-worker@std-1 goldbach-ci-worker@grh-1
```

打开 `https://monitor.goldbach.tech/admin` 确认所有 Worker 在线、Base 快照与 Git 同步正常即可投入生产。

### 5.4 宿主机平衡内存护栏（Slice + ZRAM `mem_limit` + 定期 Compact）

为兼顾高吞吐与宿主机绝对稳定，所有生产机遵循统一红线：**`Slice MemoryMax + zram mem_limit <= 90% 物理内存`**，为内核页缓存、Master（`OOMScoreAdjust=-900`）与 SSH 隧道留足安全垫：

| 护栏层级 | 配置位置 | `g9ae` (32C / 128G) | `XUPT` (48C / 251G) | 作用 |
| --- | --- | --- | --- | --- |
| **1. ZRAM 压缩气囊** | `goldbach-zram-swap.service` + `goldbach-zram-compact.timer` | `zram0 mem_limit=24G` + 5m compact | `zram0 mem_limit=32G` + 5m compact | 吸收脉冲尖峰与冷页，硬顶防 ZRAM 吃光物理 RAM |
| **2. 总内存护栏 Slice** | `goldbach-ci-workers.slice` + `10-slice.conf` | `MemoryHigh=86G` / `MemoryMax=92G` | `MemoryHigh=192G` / `MemoryMax=204G` | 将全部 Worker 及瞬态 `gbci-job-*` 沙箱纳入同一 cgroup v2 父级 |
| **3. 单沙箱与 PSI 护栏** | `/etc/goldbach-ci-v4/worker.toml` | `sandbox_swap_mb=32768`，PSI `16G / 15% / 2m / 5m` | `sandbox_swap_mb=32768`，PSI `16G / 15% / 2m / 5m` | 放行静态冷页与瞬时 spike，拦截持续 swap 死抖 |

#### 一键部署护栏与禁用 Ubuntu `apport`

```bash
# 1. 安装 zstd ZRAM、5 分钟定时 compact 与内核参数
sudo cp /opt/goldbach-ci-v4/deploy/scripts/goldbach-zram-setup.sh /usr/local/sbin/
sudo chmod 755 /usr/local/sbin/goldbach-zram-setup.sh
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-zram-swap.service /etc/systemd/system/
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-zram-compact.service /etc/systemd/system/
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-zram-compact.timer /etc/systemd/system/
sudo cp /opt/goldbach-ci-v4/deploy/sysctl/99-goldbach-zram.conf /etc/sysctl.d/
sudo sysctl --system

# 2. 安装总护栏 Slice 与 Worker drop-in（按物理内存调整 MemoryHigh / MemoryMax）
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-ci-workers.slice /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/goldbach-ci-worker@.service.d
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-ci-worker@.service.d/10-slice.conf \
        /etc/systemd/system/goldbach-ci-worker@.service.d/

sudo systemctl daemon-reload
sudo systemctl enable --now goldbach-zram-swap.service goldbach-zram-compact.timer
sudo systemctl start goldbach-ci-workers.slice

# 3. 永久关闭 Ubuntu apport（防止 Lean 崩溃时被桌面崩溃收集器锁死在 Dsl 态）
if [ -f /etc/default/apport ]; then
  sudo sed -i 's/^enabled=1/enabled=0/' /etc/default/apport
fi
sudo systemctl disable --now apport.service 2>/dev/null || true
sudo sysctl -w kernel.core_pattern=core

# 4. 验收 ZRAM、Compact Timer 与 Slice
zramctl && swapon --show
systemctl list-timers goldbach-zram-compact.timer --no-pager
systemctl show -p ControlGroup,MemoryHigh,MemoryMax,MemorySwapMax goldbach-ci-workers.slice
```

---

## 6. 日常滚动升级、按 Tag 发布/回滚与运维交接

### 6.1 一条命令升级或回滚（支持 Branch / Release Tag）

`scripts/update.sh` 已内置代理兼容、`uv sync --frozen`、`check-config` 预检与平滑重启：

```bash
# 1. 升级到最新 main（同时更新 Master 和所有 Worker）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh

# 2. 精准升级或回滚到指定 Release Tag（如 v4.6.0）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref v4.6.0

# 3. 仅改了 Master / 前端 UI（未改 Worker 代码），只重启 Master（<1s 无感，在途 Worker 不受影响）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref v4.6.0 --role master

# 4. 纯 Worker 宿主机（如 XUPT 快车道）仅升级 Worker
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref v4.6.0 --role worker
```

> **零中断升级机制**：Worker 收到 `SIGTERM` 或检测到本机包版本变更（`auto_restart_on_upgrade = true`）后，会持续保活心跳直至在途作业完成并正常上报结果（配合 `KillMode=process` + `TimeoutStopSec=18000`），空闲 Worker 秒级重启、忙碌 Worker 零丢单零重排。

### 6.2 现网双机生产现状与交接清单

- **基线版本**：`4.6.0`（老 CI v3 的全部容器、服务与定时任务已彻底退役）。
- **阿里云杭州主节点 (`goldbach-ci-hz-g9ae`, 32C / 128G)**：
  - `goldbach-ci-master`（`OOMScoreAdjust=-900`）+ GRH / Statement Workers；
  - `goldbach-ci-workers.slice`（`MemoryHigh=86G / MemoryMax=92G`）+ `zram0 mem_limit=24G` + `goldbach-zram-compact.timer`；
  - OSS 走同地域免费内网 Endpoint（`oss-cn-hangzhou-internal.aliyuncs.com`）。
- **XUPT 快车道节点 (`goldbach-main-ci`, 48C / 251G)**：
  - 多实例 `xupt-std-*` Worker 专攻 `standard` 快车道；
  - `goldbach-ci-workers.slice`（`MemoryHigh=192G / MemoryMax=204G`）+ `zram0 mem_limit=32G` + `goldbach-zram-compact.timer`；
  - 全部节点统一运行 `lean v4.36.0` + `leck v0.5.3` + 全量只读底座。
- **公网状态页与管理台**：`https://monitor.goldbach.tech/` 与 `https://monitor.goldbach.tech/admin`。

### 6.3 SQLite 热备与 Prometheus 监控

- **SQLite 热备**（禁止直接 `cp` 写入中的 WAL 文件）：
  ```bash
  sqlite3 /var/lib/goldbach-ci-v4/master.sqlite ".backup '/backup/master-$(date +%F).sqlite'"
  ```
- **Prometheus**：内网本机采集 `GET http://127.0.0.1:8780/metrics`（`goldbach_ci_jobs_submitted_total`、`goldbach_ci_jobs_finished_total`、`goldbach_ci_workers_online`、`goldbach_ci_queue_depth`；公网 `monitor.goldbach.tech/metrics` 已封禁）。

### 6.4 常见问题排查

| 现象 | 排查命令 / 原因与解法 |
| --- | --- |
| Worker 启动即报 `HTTP 401` | 核对 `CI_WORKER_JWT` 是否过期或与 Master `.jwt_secret` 不一致 |
| `worker check` 报 `systemd-run` 失败 | 确认宿主机启用 cgroup v2 且 `goldbach-sandbox` 对 `base_dir` / `lean` / `leck` 有读/执行权限 |
| `leck` 报权限拒绝（`Permission denied`） | 确认 `/var/lib/goldbach-ci-v4/cache/leck/{records,objects}` 存在且 `chmod 0777` |
| 日志出现 `[ZRAM-THRASH-BACKOFF]` 或 `zram_thrash` 中止 | 证明单模块常驻工作集超出单槽物理内存并在 ZRAM 持续换页；建议拆分重计算模块、压缩内核项规模或显式声明低并发 `compile_profile` |
| 深层 `@Nat.rec` / `let rec` 触发 `maxRecDepth` 或栈溢出 | 确认已升级至 `leck >= 0.5.3` 且 Worker 已注入 `LimitSTACK=512 MiB` / `--tstack=400000` / `RUST_MIN_STACK=128 MiB` |
| 沙箱崩溃后长期卡在 `Dsl` 状态无日志输出 | 检查 `cat /proc/sys/kernel/core_pattern` 是否仍被 Ubuntu `apport` 接管；按 §5.4 禁用 `apport` |
| 作业出现 `dep_compile_timeout` | 检查 `master.toml` 五段超时配置，并确认 OSS / 本机依赖缓存正常同步 |
| Web 收不到回调 | 查看 `/admin` `Outbox 待投递回调` 及 `journalctl -u goldbach-ci-master -n 100`，核对 `web_callback_base_url` 与 `CI_WEB_TOKEN` |
