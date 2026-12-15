# Goldbach CI v4 (`4.5.22`) — Agent 与开发者交接指南 (`AGENTS.md`)

本文件面向在 `Goldbach-Proofs/goldbach-ci`（`main` 分支，CI v4）进行开发、运维、升级或跨仓联调的 AI Agent 与人类开发者。

> 旧版 v3（Jenkins / Docker / SSH forced-command）已冻结归档至 **`frozen` 分支**与 Release **`3.0.0-frozen`**，切勿把旧版脚本混入 `main`。

---

## 1. 系统定位与架构红线

1. **彻底独立于旧版 CI**：CI v4 不兼容旧版 Jenkins / Docker / SSH 远端执行 / `kproof` / `overlay_proofs` / Web v3 拉单桥。用户证明编译必须走纯 `lean` 动态 DAG 并发 + `leck match` 独立内核重放。
2. **单向出站与最小权限原则**：
   - Worker 永远不监听公网端口、不接触 Git/GitHub、不持有 OSS AK/SK，仅凭无状态 HS256 JWT 出站连接 Master。
   - **安全边界**：`.leck.tar.gz` 缓存包的上传与下载**严格限定 `TrustLevel.TRUSTED` Worker**；Master 仅在 `accepted` 或冷依赖官方模块补编时签发短期 `PUT` 预签名直传 URL，绝不缓存被拒提交产物。
3. **密钥安全红线**：
   - 任何 Token / JWT Secret / OSS AK/SK / `.pem` 私钥内容绝不可写入 TOML、源码、测试日志、CLI 参数或文档。
   - 敏感凭据统一经 `chmod 600` 的 `/etc/goldbach-ci-v4/master.env`（`CI_WEB_TOKEN`、`OSS_ACCESS_KEY_*`）和 `/etc/goldbach-ci/github-app.pem` 注入。
   - **GitHub 归档认证已砍掉静态 PAT (`GITHUB_TOKEN`)**：统一走原生 **GitHub App `.pem`**（`GitHubAppAuth`，`openssl` 签 RS256 JWT 自动换取短时 installation token）。
4. **档位隔离与自适应 OOM 降级**：
   - `standard` 作业失败或 OOM 绝不自动升级到 `grh`；外部依赖冷补编失败判 `verdict="error"`（`dep_compile_oom` / `dep_compile_timeout`），**绝不误判用户证明 `rejected`**。
   - `DagCompiler` 默认从 **`8j 1t`** 起步（GRH 单容器 `8C`，强制 `j × t <= cpu_cap`，支持用户 `compile_profile` 声明上限 `auto`/`8j1t`/`4j1t`/`2j1t`/`1j1t`）；遇 OOM 保留已编完模块的 `.olean` 进度并按 **`8j 1t → 4j 1t → 2j 1t → 1j 1t`** 阶梯续编，仅 `1j 1t` 仍 OOM 才判 `REJECTED (oom_killed)`。
5. **预编译静态前端**：
   - 修改 `ui/src/**` 后，**必须**执行 `cd ui && npm run build`（内含 `vue-tsc --noEmit`）并将 `src/goldbach_ci/master/static/` 一并提交，保证生产机零 Node.js 依赖。

---

## 2. 仓库目录与模块职责

```text
goldbach-ci/
├── pyproject.toml                  # Python 3.14+ 项目元数据（当前版本 4.2.15，HTTP 客户端使用 httpx2[http2]）
├── uv.lock                         # 锁定的可复现依赖树
├── src/goldbach_ci/
│   ├── __init__.py                 # __version__ = "4.2.15"
│   ├── cli.py                      # 统一 CLI：`goldbach-ci master|worker ...`
│   ├── shared/
│   │   ├── protocol.py             # 全系统 Pydantic v2 契约（含 PublicStatusResponse 24h 聚合分析）
│   │   ├── config.py               # TOML + ENV 配置加载器（默认路径全部隔离在 goldbach-ci-v4）
│   │   ├── policy.py               # Policy v4 静态预检（tar.gz、128KiB、<=128 文件/16MiB、深度<=3、主干依赖闭包<=1024）
│   │   └── hashing.py              # SHA-256、MD5-B64、DAG 传递 cache_key、Webhook/LocalStorage HMAC
│   ├── master/
│   │   ├── app.py                  # FastAPI：/ci/v4/*（含 timeout-boost）、/api/worker/v1/*、/api/public/v1/*、/api/admin/v1/*（含策略与档位默认超时热调）、SPA
│   │   ├── db.py                   # SQLite WAL（6+1 表，含 job_timeout_boosts 审计表）、服务端分页搜索、24h 吞吐/错误归因/四段耗时聚合
│   │   ├── scheduler.py            # 长轮询唤醒、租约回收、Outbox 指数退避回调、Git 60s 轮询、Merge Train、超时延长与档位热调护栏
│   │   ├── git_repo.py             # GitHubAppAuth (.pem RS256)、bare proof-repo.git、batch 读源码、PR 批量合入
│   │   ├── jwt_auth.py             # 无状态 HS256 JWT 签发与校验（含 trust 闸门）
│   │   ├── storage.py              # LocalStorage / OssStorage（repo-path 标准前缀读写与预签名）
│   │   ├── preflight.py            # Master Fail-Fast 预检（OSS 探针 + GitHub App 写权限探针）
│   │   └── static/                 # Vue 3 预编译静态产物（随仓提交）
│   └── worker/
│       ├── agent.py                # 心跳（含热续命 active_job_limits）、长轮询领单、孤儿 work/job-* 自动回收、阶段上报、HTTP/2 并行缓存同步
│       ├── compiler.py             # 纯 `lean` 动态 DAG 编译器 + 自适应 OOM 阶梯降级与断点续编
│       ├── leck_runner.py          # `leck match` / `leck goal`（含非基线 statement_imports 冻结 --goal-id）与本地安装标记校验
│       ├── sandbox.py              # Linux `systemd-run` cgroup v2 硬墙（动态 deadline_fn、128M 栈、TasksMax=4096、LimitCORE=0）
│       ├── cache.py                # 共享本地缓存：olean/{key}.olean 与 {key}.leck.tar.gz 并排 + installed/*.json 快速跳过重复解压
│       ├── sysinfo.py              # 宿主机 CPU/RAM/Disk 遥测
│       └── preflight.py            # Worker 启动预检
├── ui/                             # Vue 3 + TypeScript + Vite 集群状态与管理面板（含 Admin 策略配置与实时加时）
├── tools/                          # mock_web_backend.py / prewarm_cache.py（低优先级自底向上拓扑 .olean 预热器）
├── deploy/                         # master.prod.toml / worker.toml / nginx / systemd（含 prewarm & autoscaler）/ slice / zram 模板
├── scripts/                        # bootstrap.sh / update.sh（支持 --ref <tag> / --role，必须 LF 换行）
├── docs/                           # deployment.md / web-api-spec.md / architecture.md / technical-report.md
└── tests/                          # 69 个单元与端到端异步测试
```

---

## 3. 现网生产拓扑速查（`goldbach-main-ci` 交接现状）

| 组件 / 路径 | 现网真实配置 | 说明 |
| --- | --- | --- |
| **主 CI 宿主机** | `goldbach-main-ci`（XUPT 校园网，48C Xeon Gold 6330 / 251 GiB RAM / 984G 单盘） | 优先 `ssh -J goldbach-web ...`（`127.0.0.1:2222`）登录；已禁用 Ubuntu `apport`（`kernel.core_pattern=core`） |
| **代码与配置目录** | `/opt/goldbach-ci-v4`、`/etc/goldbach-ci-v4`、`/var/lib/goldbach-ci-v4` | 老 CI v3 服务/定时器/5 个 Jenkins 容器已全部停用并取消自启（运行中 Docker 容器数为 0） |
| **在跑 Worker 与护栏** | **`8 grh`（`grh-1..8`）+ `1 statement`（`stmt-1`）** 共 9 个主力 Worker（`route_all_to_grh = true`）；全部归属 `goldbach-ci-workers.slice` + **768 GiB `zstd` ZRAM**（`goldbach-zram-swap.service`）；`sandbox_swap_mb = 32768` | 另有低优先级拓扑预热 `goldbach-ci-prewarm.service` 与外部弹性看门狗 `goldbach-ci-autoscaler.service`（dry-run）；详见 [docs/deployment.md](docs/deployment.md) |
| **Web ↔ Master 与公网面板** | `goldbach-ci-v4-tunnel.service` (`-R 127.0.0.1:8780:127.0.0.1:8780 xupt-ci-tunnel@47.108.30.3`) | 主站 `goldbach-web` 本机直连 `http://127.0.0.1:8780/ci/v4/*`；公网监控面板已切至 **`https://monitor.goldbach.tech/`**（`/admin` Bearer 鉴权，`/ci/`、`/api/worker/`、`/api/storage/`、`/metrics` 均 `404`） |
| **超时与延长控制面** | `grh`（`16C/64G`）默认 `15m / 90m / 180m / 180m`（`job_timeout = 480m`）；`standard`（`8C/32G`）默认 `15m / 90m / 120m / 120m`（`job_timeout = 360m`）；`@goldbach-assembly` 重放保底 **6h**；支持 Admin 在线热调各档位默认超时及单任务 **8h+8h** 超时延长（含心跳热续命） | 沙箱内置 `LimitSTACK=128 MiB` + `--tstack=400000` + `RUST_MIN_STACK=128 MiB` + `TasksMax=4096` + `LimitCORE=0` |
| **GitHub 归档认证** | GitHub App `#5932842` / Installation `#186036038` / `/etc/goldbach-ci/github-app.pem` | 目标仓 `CGandGameEngineLearner/goldbach-proofs` (`main`)，`contents:write` + `pull_requests:write` 已验通 |
| **OSS 缓存布局** | Bucket `ai4s-artifacts-hz-69e8sdcn`（公网 `https://oss-cn-hangzhou.aliyuncs.com`） | 新产物：`maintenance/goldbach-main/ci-v4/artifacts/<ModPath>/{key}.{olean,leck.tar.gz}`；老缓存零拷贝透传：`maintenance/goldbach-main/cache-pool/v1/main/...`；本机缓存上限 `max_cache_gb = 680.0` |
| **工具链与基座** | `lean`: `/opt/goldbach-ci/toolchains/lean-4.36.0/bin/lean`<br>`leck`/`leck-worker`: `/opt/goldbach-ci/checker-releases/leck-v0.4.0/bin/`<br>`base_dir`: `/var/lib/goldbach-ci-v4/base` | 物理清理 `/opt/goldbach-ci` 前，务必先迁移 `lean-4.36.0`、`leck-v0.4.0` 与 `github-app.pem` |
| **校园网代理规则** | `goldbach-ci-relay-tunnel.service` 提供 `127.0.0.1:3128`；`master.env` 配 `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:3128` 供 GitHub 使用，`NO_PROXY` 排除本机与 OSS | 跑 `uv sync` 时走直连清华源（`update.sh` 已自动处理 `unset HTTP_PROXY`） |

---

## 4. 常用运维命令速查

```bash
# 按 Release Tag 或最新 main 一键滚动升级（自动处理 git 代理 + uv 直连 + check-config + 重启）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh                      # 升级到最新 main（master + workers）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref 4.0.0-beta.2   # 升级/回滚到指定 tag
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --role master        # 仅升级重启 Master（<1s 无感）

# 扩容更多 Worker（例如老 CI 下线后在 48C/251G 宿主机扩到 std-2 ~ std-4、grh-2）
set -a && source /etc/goldbach-ci-v4/master.env && set +a
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci master issue-token \
  --config /etc/goldbach-ci-v4/master.toml --worker-id std-2 --tier standard --trust trusted --days 365 \
  | sed 's|^CI_MASTER_URL=.*|CI_MASTER_URL=http://127.0.0.1:8780|' \
  > /etc/goldbach-ci-v4/workers/std-2.env
chmod 600 /etc/goldbach-ci-v4/workers/std-2.env
systemctl enable --now goldbach-ci-worker@std-2
```

---

## 5. 开发与变更必跑检查清单

```bash
# 1. 如修改了 ui/ 源码，先重建静态产物
cd ui && npm run build && cd ..

# 2. 如修改了 pyproject.toml 依赖/版本号，更新 uv.lock
uv lock

# 3. Python 静态检查 + 全量测试
uv run ruff check src tests tools
uv run pytest -v

# 4. 确认 scripts/*.sh 为 LF 换行（无 CRLF）
```
