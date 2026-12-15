# Goldbach CI v4 (`4.5.22`) — 生产部署、可控超售扩容与运维交接指南

本指南面向生产运维与交接，完整覆盖：
1. **全新生产部署**（Master + 多实例 `standard` / `grh` Worker + 阿里云 OSS + Nginx TLS + GitHub Merge Train）
2. **宿主机可控内存超售与 `5+5` 扩容实践**（128G `zstd` ZRAM + `goldbach-ci-workers.slice` 内存护栏 + 沙箱加固与禁用 `apport`）
3. **公网监控面板映射（`https://monitor.goldbach.tech/`）、日常无感滚动升级与生产排障**

> 如需单机无 OSS 小机冒烟，将模板换为 [deploy/master.smoke.toml.example](../deploy/master.smoke.toml.example) 即可。

---

## 1. 环境前置条件

| 节点角色 | 必需组件 | 说明 |
| --- | --- | --- |
| **Master** | Linux (systemd)、`uv`（自动安装 Python 3.14）、`git`、Nginx（生产 TLS） | 无需安装 Node.js、Lean、Docker 或 Jenkins |
| **Worker** | Linux (cgroup v2 + systemd)、`uv`、`lean` `v4.36.0`、`leck` / `leck-worker` (`>= 0.4.0`)、只读 Mathlib + GRH Base 快照目录 | 无需 Git/GitHub Token、OSS AK/SK 或 Node.js |

部署前核对宿主机基础环境：

```bash
stat -fc %T /sys/fs/cgroup     # 期望输出: cgroup2fs
lean --version                 # 期望包含: 4.36.0
leck --version                 # 期望 >= 0.4.0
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

## 3. 准备只读基础底座（Mathlib + GRH 805 模块）

每个 Worker 宿主机需在 `/var/lib/goldbach-ci-v4/base/lean` 下放置锁定版本 `v4.36.0` 的只读底座（可由同机共享给该机所有 `standard` / `grh` Worker）：

```text
/var/lib/goldbach-ci-v4/base/
├── BASELINE_IDENTITY                      # 可选，跨机一致的基线标识
└── lean/
    ├── lean-toolchain                     # leanprover/lean4:v4.36.0
    ├── lakefile.toml
    ├── lake-manifest.json
    └── .lake/
        ├── build/lib/lean/                # Main, Statements, Lib/*, New/*, ResearchSupport/* (805 .olean)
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
- `[storage]`：`backend = "oss"`、`oss_bucket`、`oss_endpoint`（杭州同地域优先内网 Endpoint）、`oss_prefix = "maintenance/goldbach-main/ci-v4"`
- `[cache]`：`remote_sync = true`、`max_artifact_upload_mb = 1024`
- `[github_sync]`：`enabled = true`、`repo = "CGandGameEngineLearner/goldbach-proofs"`、`target_branch = "main"`、`dry_run = false`

**五段独立超时预算与资源配额（`4.2.6` 现网生产标准，已与 Web 站内公告及 CLI 提示对齐）**：

| 档位 | CPU / RAM | `cache_fetch` | `dep_compile` | `compile` | `replay` | `statement` | `job_timeout` | `fsize_mb` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `statement` | `4C / 16G` | `120s` (2m) | `600s` (10m) | `300s` (5m) | `300s` (5m) | `120s` (2m) | `900s` (15m) | `512 MiB` |
| `standard` | `8C / 32G` | `300s` (5m) | `5400s` (90m) | `7200s` (120m) | `7200s` (120m) | `120s` (2m) | `21600s` (360m) | `1024 MiB` |
| `grh` | `16C / 64G` | `300s` (5m) | `5400s` (90m) | `10800s` (180m) | `10800s` (180m) | `120s` (2m) | `28800s` (480m) | `1024 MiB` |

> **题面核验（`check_statement`，`4.2.6+`）路由与执行约定**：
> - **按实际依赖自动分档**：纯基础库（如 `Mathlib` / `ResearchSupport.Defs`）优先走 `statement`（无在线节点时回落 `grh` 或 `standard`）；带普通社区依赖（`Conjectures.*` 且不传递导入 GRH）走 `standard`（若开启 `route_all_to_grh = true` 则统一走 `grh` 避免滞留）；直接或间接导入 GRH 基础库（`Main` / `Statements` / `Lib.*` / `New.*`）走 `grh`；
> - **提交 SHA 锁定回源**：入队时记录 `target_main_sha` 并在本地 bare 镜像保留 `refs/goldbach-ci/pins/<sha>`，直至关联作业终态后再由清理循环回收；
> - **Leck 题面核验与只读快照**：统一调用 `leck goal`（`>= v0.4.0`，官方发布包 `leck-v0.4.0-x86_64-unknown-linux-gnu.tar.gz` SHA-256 `d14ca6df4586629bf10e30bd8e939f1f81d33e49c41f4a837ea1597e0b325c55`），宿主机启动时自动将纯 Mathlib 环境预热到 `/var/lib/goldbach-ci-v4/goal-env`（`root:root 0755`），题面沙箱严格以只读方式挂载；新版 `leck` 与 `leck-worker` 建议按版本目录并存安装（如 `/opt/goldbach-ci/checker-releases/leck-v0.4.0/bin/{leck,leck-worker}`），切流时不覆盖在途作业使用的旧二进制。

> **沙箱内核级硬限（内置，无需手配）**：
> - **512 MiB 栈上限**：`systemd-run` 显式设置 `LimitSTACK=536870912`（消除 Linux/systemd 默认 8 MiB 主线程栈对深层 `@Nat.rec` / `decide +kernel` 的栈溢出），Lean 统一传入 `--tstack=400000`，Leck 内核重放统一注入 `RUST_MIN_STACK=134217728`；
> - **线程与核心转储上限**：`TasksMax=4096`（消除万行大文件触发 Lean 线程池打满 `256` 报 `failed to create thread: Resource temporarily unavailable`）+ `LimitCORE=0`。

在 `/etc/goldbach-ci-v4/master.env`（`chmod 600`）填入密钥：
- `CI_WEB_TOKEN`（必填，>= 16 字符）：与 `goldbach-web` 约定的唯一共享密钥（入站 Bearer 鉴权 + 出站回调 HMAC-SHA256 签名）
- `CI_ADMIN_TOKEN`（可选，>= 8 字符）：`/admin` 面板登录密码（留空首次启动自动生成至 `/var/lib/goldbach-ci-v4/.admin_token`）
- `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET`（开启 OSS 且未挂 ECS RAM Role 时必填）
- `CI_JWT_SECRET`：**无需手配**，首次启动自动生成并持久化在 `/var/lib/goldbach-ci-v4/.jwt_secret`（`0600`）
- **GitHub 归档/合入认证**：在 `/etc/goldbach-ci-v4/master.toml` 的 `[github_sync]` 段配置 `app_id`、`installation_id` 与 `private_key_path = "/etc/goldbach-ci/github-app.pem"`（直接复用现网 GitHub App 私钥，自动换取短时 installation token，无需静态 PAT）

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
  - `/`、`/admin`、`/assets/`、`/api/public/v1/status` 反代至 `http://127.0.0.1:8780`（经 `goldbach-ci-v4-tunnel` 回连 CI Master）；
  - `/api/admin/v1/` 开放 `GET/POST/HEAD`（由 FastAPI 强制校验 Bearer `CI_ADMIN_TOKEN`）；
  - 保留原有 `/console/`、`/api/hourly-pass`、`/api/hourly-pass.csv` 指向 `http://127.0.0.1:18950`（`goldbach-admin.service`）；
  - **显式对 `/ci/`、`/api/worker/`、`/api/storage/`、`/metrics` 返回 `404`**，确保内部提交、Worker 协议与 Prometheus 指标绝不暴露到公网监控域名。

---

## 5. 部署与扩容 Worker 节点

### 5.1 配置公共 `worker.toml`

```bash
sudo cp /opt/goldbach-ci-v4/deploy/worker.toml.example /etc/goldbach-ci-v4/worker.toml
```

核心默认行为：
- **本地共享缓存并排布局**：同机所有 Worker 共享 `/var/lib/goldbach-ci-v4/cache`，`olean/{cache_key}.olean` 与 `{cache_key}.leck.tar.gz` **同名并排**存放（与 OSS `artifacts/<Module/Path>/{cache_key}.{olean,leck.tar.gz}` 一致），`leck/{records,objects}` 为 Leck 独立活动存储。
- **自适应并发与 OOM 断点阶梯降级**：默认 `max_parallel_modules = 4`、`oom_backoff_ladder = [[4,4], [2,4], [2,2], [1,2], [1,1]]`（先砍并发进程数以立减内存倍率，再砍单进程线程数）。任一模块 OOM 自动保留已编完模块的 `.olean`，回收同批进程并降级续编，仅 `1j 1t` 仍 OOM 才判 `REJECTED (oom_killed)`。

### 6.2 签发无状态 Worker JWT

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

> 若系统 `lean` / `leck` 位于非标准路径（例如 `/root/.elan/bin`），可在 `/etc/goldbach-ci-v4/worker.toml` 写绝对路径或在 `/etc/goldbach-ci-v4/workers/*.env` 补充 `PATH=...` 与 `ELAN_HOME=...`。

### 6.3 Worker 自检与拉起待命

```bash
set -a && source /etc/goldbach-ci-v4/workers/std-1.env && set +a
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci worker check --config /etc/goldbach-ci-v4/worker.toml

sudo systemctl enable --now goldbach-ci-worker@std-1 goldbach-ci-worker@grh-1
```

打开 `https://monitor.goldbach.tech/admin` 确认所有 Worker 在线、Base 快照与 Git 同步正常即可投入生产。

### 6.4 宿主机可控内存超售（128G ZRAM + Slice 护栏）与 `5+5` 扩容实践

#### 为什么可以超售到 `5 standard + 5 grh`？
在 48 核（Xeon Gold 6330）/ 251 GiB RAM 生产宿主机（`goldbach-main-ci`）上的实测统计（182 条真实作业）：
- `standard`（配额 `6C / 32G`）：平均峰值内存仅 **0.65 GiB**，最大 **6.68 GiB**；
- `grh`（配额 `16C / 48G`）：平均峰值内存 **1.71 GiB**，单文件最大 **8.19 GiB**；遇到重型计算触发 AIMD 退避至 `1j 1t` 后，单作业通常稳定在 **~10 GiB / 1 核**。
- 因此标称 `5×32G + 5×48G = 400 GiB`（约 `1.59x` 轻度超售）在绝大多数时间仅占用 25~90 GiB 物理内存，可将 48 核利用率从不足 20% 显著拉升，同时通过**三层护栏**保证极端并发尖峰绝不拖死宿主机、Master 或 SSH 隧道：

| 护栏层级 | 配置位置 | 现网参数（`v4.2.8`） | 作用 |
| --- | --- | --- | --- |
| **1. 宿主机 ZRAM 压缩气囊** | `goldbach-zram-swap.service` + `99-goldbach-zram.conf` | `768G zstd`（48 并发流，prio `100`）；`vm.swappiness=20`、`vm.page-cluster=0`、`vm.watermark_scale_factor=200` | 极端尖峰时把冷页按 ~2.6–3.2× 压缩比压入纯内存盘，零磁盘 swap 抖动 |
| **2. 总内存护栏 Slice** | `goldbach-ci-workers.slice` + `goldbach-ci-worker@.service.d/10-slice.conf` | `MemoryHigh=205G`、`MemoryMax=230G`、`MemorySwapMax=448G` | 将全部 Worker **以及所有瞬态 `gbci-job-*` 沙箱**装入同一父级 cgroup v2 slice，为 OS + Master + SSH 隧道锁死 **21+ GiB** 绝对安全垫 |
| **3. 单沙箱可控气囊** | `/etc/goldbach-ci-v4/worker.toml` + `workers/*.env` | `sandbox_slice = "goldbach-ci-workers.slice"`、GRH `CI_WORKER_SANDBOX_SWAP_MB=65536` | 允许 GRH 单沙箱最多借用 64 GiB zram 扛住高达 128 GiB 的短时尖峰；撞墙触发 cgroup OOMKill → 保留已编 `.olean` 按 `8j2t → 1j1t` 退避降级 |

> **关键实现细节（`4.0.4+`）**：systemd 会将带短横线的 slice 名按前缀展开为多级目录（`goldbach-ci-workers.slice` 对应 `/sys/fs/cgroup/goldbach.slice/goldbach-ci.slice/goldbach-ci-workers.slice`）。`SandboxRunner` 内置 `_slice_cgroup_dir()` 自动解析该路径，确保接入自定义 slice 后实时 CPU / 内存 / OOM 监控不受影响。

#### 一键部署可控超售护栏与禁用 Ubuntu `apport`

```bash
# 1. 安装 128G zstd ZRAM 持久化服务与内核参数
sudo cp /opt/goldbach-ci-v4/deploy/scripts/goldbach-zram-setup.sh /usr/local/sbin/
sudo chmod 755 /usr/local/sbin/goldbach-zram-setup.sh
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-zram-swap.service /etc/systemd/system/
sudo cp /opt/goldbach-ci-v4/deploy/sysctl/99-goldbach-zram.conf /etc/sysctl.d/
sudo sysctl --system

# 2. 安装总护栏 Slice 与 Worker drop-in
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-ci-workers.slice /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/goldbach-ci-worker@.service.d
sudo cp /opt/goldbach-ci-v4/deploy/systemd/goldbach-ci-worker@.service.d/10-slice.conf \
        /etc/systemd/system/goldbach-ci-worker@.service.d/

# 3. 确认 /etc/goldbach-ci-v4/worker.toml 包含 sandbox_slice 与 sandbox_swap_mb（见 deploy/worker.toml.example）
#    sandbox_slice = "goldbach-ci-workers.slice"
#    sandbox_swap_mb = 4096

sudo systemctl daemon-reload
sudo systemctl enable --now goldbach-zram-swap.service
sudo systemctl start goldbach-ci-workers.slice

# 4. 永久关闭 Ubuntu apport（防止 9+ GiB Lean 崩溃时被桌面崩溃收集器锁死在 Dsl 态数分钟）
if [ -f /etc/default/apport ]; then
  sudo sed -i 's/^enabled=1/enabled=0/' /etc/default/apport
fi
sudo systemctl disable --now apport.service 2>/dev/null || true
sudo sysctl -w kernel.core_pattern=core

# 5. 验收 ZRAM、Slice 与扩容至 5+5（std-1..5、grh-1..5）
zramctl && swapon --show
systemctl show -p ControlGroup,MemoryHigh,MemoryMax,MemorySwapMax goldbach-ci-workers.slice
```

> **为什么不建议直接冲 `6+6` 或 `256G zram` 无限制 Swap？**  
> 1. 48 物理核在 `6×6 + 6×16 = 132` 标称核下（`2.75x` CPU 超售）容易引发 L3 Cache 抖动；  
> 2. 放开无上限 Swap 会破坏单沙箱的 AIMD OOM 快速降级，把原本 2 分钟可降级跑通的模块拖成数十分钟 thrashing 超时。如需更高并发，建议先在 `goldbach-ci` 中增加“领单前 `MemAvailable` 水位背压”再上调 Worker 数量。

---

## 7. v3 → v4 生产切流与回滚清单

1. **切流前**：按第 2–5 节拉起 CI v4 Master + Workers，确认 `/healthz`、`GET /api/public/v1/status`、`/admin` 节点列表全部健康。
2. **Web 发版切流**：在 `goldbach-web` 配置 `CI_BASE_URL=https://ci.goldbach.tech`（走 `/ci/v4/*`）与同一 `CI_WEB_TOKEN` 并发布；旧版 v3 节点完成在途作业后停止拉单并下线（源码冻结在 `frozen` 分支 / Release `3.0.0-frozen`）。
3. **观察要点**：
   - 查看 `/admin` 作业分页列表与弹窗日志，核对 `cache_hits`、OOM 降级日志（`[OOM-BACKOFF]`）、Leck 重放耗时及 `Outbox` 待投递数为 `0`；
   - 确认新通过的证明在 OSS `maintenance/goldbach-main/ci-v4/artifacts/...` 下同时生成 `.olean` 与 `.leck.tar.gz`，且 Merge Train 正常提 PR 合入主仓。
4. **预热期结束后**：将 `/etc/goldbach-ci-v4/master.toml` 中 `dep_compile_timeout_s` 从 `3600` 按需调整回 `1800` 并 `systemctl restart goldbach-ci-master`（<1s 无感重启，不影响在途 Worker）。

---

## 8. 日常滚动升级、按 Tag 发布/回滚与运维交接

### 8.1 一条命令升级或回滚（支持 Branch / Release Tag）

`scripts/update.sh` 已内置校园网代理兼容（`git fetch` 走 `master.env` 中的代理，`uv sync --frozen` 自动直连 PyPI 镜像）、`check-config` 预检与平滑重启：

```bash
# 1. 升级到最新 main（同时更新 Master 和所有 Worker）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh

# 2. 精准升级或回滚到指定 Release Tag（如 4.0.0-beta.2）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref 4.0.0-beta.2

# 3. 仅改了 Master / 前端 UI（未改 Worker 代码），只重启 Master（<1s 无感，在途 Worker 不受影响）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref 4.0.0-beta.2 --role master
```

> **什么时候需要重启 Worker？**  
> - 只改了 `master/` 或 `ui/`（前端面板、状态页、调度/归档接口）：`--role master` 即可，<1s 完成；  
> - 改了 `worker/`、`shared/` 或 `pyproject.toml` 版本/依赖：用默认 `--role all`。自 **`4.0.3+`** 起，Worker 收到 `SIGTERM` 优雅停机后会**持续保活心跳直至在途作业完成并正常上报结果**（配合 `KillMode=process` + `TimeoutStopSec=18000` 覆盖 `270m` 任务上限），空闲 Worker 秒级重启、忙碌 Worker 零丢单零重排，直接执行 `update.sh` 即可，无需人工守候。

### 8.2 生产机（`goldbach-main-ci`）现状与交接清单

- **当前版本**：`4.2.8`（老 CI v3 的 5 个 Jenkins 容器及全部旧 v3 服务/定时器/旧监控已彻底停用并取消自启，当前运行中 Docker 容器数为 **0**）。
- **在跑核心服务（全部 `enabled`）**：
  - CI v4 控制面与计算节点：`goldbach-ci-master`、`goldbach-ci-worker@{grh-1..8, stmt-1}`（常驻 **8 GRH + 1 STMT**，洪峰可秒拉 `grh-9..16`，全部归属 `goldbach-ci-workers.slice`）；
  - 宿主机内存气囊：`goldbach-zram-swap.service`（768G `zstd` ZRAM，prio `100`）；
  - 必要隧道（切勿误停）：
    - `goldbach-ci-v4-tunnel.service`（`-R 127.0.0.1:8780:127.0.0.1:8780 xupt-ci-tunnel@47.108.30.3`，Web 主站直连 Master 与公网监控面板）；
    - `goldbach-xupt-tunnel.service`（`-R 127.0.0.1:2222:...`，跳板 SSH + Beszel）；
    - `goldbach-ci-relay-tunnel.service`（`-L 127.0.0.1:3128:...`，Master 访问 GitHub 所需本地代理）；
  - 基础设施与备份：`goldbach-main-ci-beszel.service`、`goldbach-snapshot-{hourly,prune,verify}.timer`（restic 本地加密快照）。
- **查看集群状态页与管理台**：
  - **公网地址**：`https://monitor.goldbach.tech/`（公开状态页）与 `https://monitor.goldbach.tech/admin`（输入 `/var/lib/goldbach-ci-v4/.admin_token` 或自定义 `CI_ADMIN_TOKEN` 登录查看实时作业日志、排空维护、签发 JWT）；原 Web 管理台 `https://monitor.goldbach.tech/console/` 完整保留。
  - **本机直连备用**：`ssh -N -L 18780:127.0.0.1:8780 goldbach-web` → `http://127.0.0.1:18780/`。
- **未来若需物理删除遗留旧目录 `/opt/goldbach-ci` 的注意事项**：
  - **先将 `/opt/goldbach-ci/toolchains/lean-4.36.0` 与 `/etc/goldbach-ci/github-app.pem` 迁到 `/opt/goldbach-ci-v4/` 和 `/etc/goldbach-ci-v4/` 并更新配置路径**，其余旧目录与 `/var/cache/goldbach-lean-deps` 均可安全删除（`/var/lib/goldbach-ci-v4/{base,cache}` 已硬链接独立保有 inode，删旧目录不受影响）。

### 8.3 SQLite 热备与 Prometheus 监控

- **SQLite 热备**（禁止直接 `cp` 写入中的 WAL 文件）：
  ```bash
  sqlite3 /var/lib/goldbach-ci-v4/master.sqlite ".backup '/backup/master-$(date +%F).sqlite'"
  ```
- **Prometheus**：内网本机采集 `GET http://127.0.0.1:8780/metrics`（`goldbach_ci_jobs_submitted_total`、`goldbach_ci_jobs_finished_total`、`goldbach_ci_workers_online`、`goldbach_ci_queue_depth`；公网 `monitor.goldbach.tech/metrics` 已封禁）。

### 8.4 常见问题排查

| 现象 | 排查命令 / 原因与解法 |
| --- | --- |
| Worker 启动即报 `HTTP 401` | 核对 `CI_WORKER_JWT` 是否过期或与 Master `.jwt_secret` 不一致 |
| `worker check` 报 `systemd-run` 失败 | 确认宿主机启用 cgroup v2 且 `goldbach-sandbox` 对 `base_dir` / `lean` / `leck` 有读/执行权限 |
| `leck` 报权限拒绝（`Permission denied`） | 确认 `/var/lib/goldbach-ci-v4/cache/leck/{records,objects}` 存在且 `chmod 0777` |
| 大证明报 `Stack overflow detected. Aborting.` | 确认 Worker 版本 `>= 4.0.2`（已内置 `LimitSTACK=134217728`、`--tstack=131072`、`RUST_MIN_STACK=134217728`） |
| 万行模块报 `failed to create thread: Resource temporarily unavailable` | 确认 Worker 版本 `>= 4.0.3`（已将 `TasksMax` 从 `256` 提升至 `4096`） |
| 沙箱崩溃后长期卡在 `Dsl` 状态无日志输出 | 检查 `cat /proc/sys/kernel/core_pattern` 是否仍被 Ubuntu `apport` 接管；按 §6.4 禁用 `apport` 并确保 Worker `>= 4.0.3`（`LimitCORE=0`） |
| 优雅重启期间 Worker 被判 `offline` 但仍在跑沙箱 | 旧版 `<= 4.0.2` 已知缺陷；升级至 `>= 4.0.3` 已修复 `SIGTERM` 期间心跳保活 |
| CI 宿主机重启后跳板 `2222` / `8780` 短暂超时 | `goldbach-web` 上旧 `sshd: xupt-ci-tunnel` 半开会话滞留导致远端端口转发失败，等待约 5 分钟内核超时释放即可自动重连（或在主站 `sshd_config` 对 `Match User xupt-ci-tunnel` 配 `ClientAliveInterval 30` / `ClientAliveCountMax 3` 缩短至 90 秒） |
| 作业出现 `dep_compile_timeout` | 检查 `master.toml` 四段超时是否已对齐 `5400s`（90m），并确认 OSS / 本机依赖缓存正常同步 |
| Web 收不到回调 | 查看 `/admin` `Outbox 待投递回调` 及 `journalctl -u goldbach-ci-master -n 100`，核对 `web_callback_base_url` 与 `CI_WEB_TOKEN` |
