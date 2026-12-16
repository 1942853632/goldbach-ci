# Goldbach CI v4 (`4.6.0`) — Agent 与开发者交接指南 (`AGENTS.md`)

本文件面向在 `Goldbach-Proofs/goldbach-ci`（`main` 分支，CI v4）进行开发、运维、升级或跨仓联调的 AI Agent 与人类开发者。

> 旧版 v3（Jenkins / Docker / SSH forced-command）已冻结归档至 **`frozen` 分支**与 Release **`3.0.0-frozen`**，切勿把旧版脚本混入 `main`。

---

## 1. 系统定位与架构红线

1. **彻底独立于旧版 CI**：CI v4 不兼容旧版 Jenkins / Docker / SSH 远端执行 / `kproof` / `overlay_proofs` / Web v3 拉单桥。用户证明编译必须走纯 `lean` 动态 DAG 并发 + `leck match` 独立内核重放（或经 `PrecompiledAudit.lean` 审计的可信预编译 `.olean` 快车道）。
2. **单向出站与最小权限原则**：
   - Worker 永远不监听公网端口、不接触 Git/GitHub、不持有 OSS AK/SK，仅凭无状态 HS256 JWT 出站连接 Master。
   - **安全边界**：`.leck.tar.{gz,zst}` 缓存包的上传与下载**严格限定 `TrustLevel.TRUSTED` Worker**；Master 仅在 `accepted` 或冷依赖官方模块补编时签发短期 `PUT` 预签名直传 URL，绝不缓存被拒提交产物。
3. **密钥安全红线**：
   - 任何 Token / JWT Secret / OSS AK/SK / `.pem` 私钥内容绝不可写入 TOML、源码、测试日志、CLI 参数或文档。
   - 敏感凭据统一经 `chmod 600` 的 `/etc/goldbach-ci-v4/master.env`（`CI_WEB_TOKEN`、`OSS_ACCESS_KEY_*`）和 `/etc/goldbach-ci/github-app.pem` 注入。
   - **GitHub 归档认证已砍掉静态 PAT (`GITHUB_TOKEN`)**：统一走原生 **GitHub App `.pem`**（`GitHubAppAuth`，`openssl` 签 RS256 JWT 自动换取短时 installation token）。
4. **档位隔离、AIMD OOM 降级与 PSI+Swap 抖动护栏**：
   - `standard` 作业失败或 OOM 绝不自动升级到 `grh`；外部依赖冷补编失败判 `verdict="error"`（`dep_compile_oom` / `dep_compile_timeout`），**绝不误判用户证明 `rejected`**。
   - `DagCompiler` 默认按 **`8j1t → 4j1t → 2j1t → 1j1t`** 纯单线程多进程阶梯调度（按档位 `cpus` 钳位并尊重用户 `compile_profile` 上限；`shared/protocol.py` 中 `LEGACY_COMPILE_PROFILE_ALIASES` 保留旧版 CLI `4j2t`/`2j2t`/`8j2t` 兼容映射，**切勿移除**）。遇 OOM 保留已编完模块的 `.olean` 进度降档续编，仅 `1j1t` 仍 OOM 才判 `REJECTED (oom_killed)`。
   - **主动 ZRAM 抖动护栏**：基于 per-worker cgroup v2 `memory.swap.current`（默认 `>= 16 GiB`）与 `memory.pressure`（`some avg60 >= 15%`），多路持续抖动 `>= 120s` 触发 `[ZRAM-THRASH-BACKOFF]` 主动降档；已在 `1j1t` 持续抖动 `>= 300s` 且无新模块产出则带内存优化提示中止，避免单任务长期锁死算力。
5. **缓存键与双模兼容性红线**：
   - `shared/hashing.py` 中的 `CACHE_KEY_VERSION = "goldbach-ci-v2-cache-v1"` 索引了线上十余万条 OSS 缓存对象，**严禁随意修改**。
   - 远端缓存默认采用 Zstd Level-4 压缩上传，同时保持 `.olean`/`.zst` 与 `.tar.gz`/`.tar.zst` 双模透明解码兼容。
6. **预编译静态前端**：
   - 修改 `ui/src/**` 后，**必须**执行 `cd ui && npm run build`（内含 `vue-tsc --noEmit`）并将 `src/goldbach_ci/master/static/` 一并提交，保证生产机零 Node.js 依赖。

---

## 2. 仓库目录与模块职责

```text
goldbach-ci/
├── pyproject.toml                  # Python 3.14+ 项目元数据（当前版本 4.6.0，HTTP 客户端使用 httpx2[http2]）
├── uv.lock                         # 锁定的可复现依赖树
├── src/goldbach_ci/
│   ├── __init__.py                 # __version__ = "4.6.0"
│   ├── cli.py                      # 统一 CLI：`goldbach-ci master|worker ...`
│   ├── shared/
│   │   ├── protocol.py             # 全系统 Pydantic v2 契约（含 PublicStatusResponse、Legacy compile_profile 别名）
│   │   ├── config.py               # TOML + ENV 配置加载器（含 thrash_watch / Zstd / OSS 内网开关）
│   │   ├── policy.py               # Policy v4 静态预检（tar.gz、128KiB、<=128 文件/16MiB、深度<=3、主干依赖闭包<=1024）
│   │   ├── hashing.py              # SHA-256、MD5-B64、DAG 传递 cache_key、分段 .olean 编解码与 HMAC
│   │   └── lean_source.py          # Lean 4 源码词法/导入解析辅助
│   ├── master/
│   │   ├── app.py                  # FastAPI 应用装配与 SPA 静态托管
│   │   ├── routes_web.py           # /ci/v4/*（作业提交、日志、取消、timeout-boost）
│   │   ├── routes_worker.py        # /api/worker/v1/*（心跳、长轮询领单、cache-get、阶段/日志/结果上报）
│   │   ├── routes_public.py        # /api/public/v1/*（公开集群状态、24h 聚合指标）
│   │   ├── routes_admin.py         # /api/admin/v1/*（策略/超时热调、排空、JWT 签发、孤儿清理）
│   │   ├── routes_deps.py          # 路由公共依赖与鉴权辅助
│   │   ├── db.py                   # SQLite WAL 门面（组合 db_schema / db_jobs / db_workers / db_cache / db_analytics）
│   │   ├── scheduler.py            # 长轮询唤醒、租约回收、Outbox 指数退避回调、Git 轮询、Merge Train 与孤儿 PR 回收
│   │   ├── git_repo.py             # GitHubAppAuth (.pem RS256)、bare proof-repo.git、Commit Pinning、PR 批量合入与退避重试
│   │   ├── jwt_auth.py             # 无状态 HS256 JWT 签发与校验（含 trust 闸门）
│   │   ├── storage.py              # LocalStorage / OssStorage（含 Zstd 与老前缀透传）
│   │   ├── preflight.py            # Master Fail-Fast 预检（OSS 探针 + GitHub App 写权限探针）
│   │   └── static/                 # Vue 3 预编译静态产物（随仓提交）
│   └── worker/
│       ├── agent.py                # Worker 主循环：心跳（热续命）、长轮询领单（429/5xx 退避）、作业调度与优雅退场
│       ├── runtime_helpers.py      # 取消竞态、JWT/版本探测、孤儿 work/job-* 回收、OSS 流量统计累加器
│       ├── transfer.py             # HTTP/2 流式 GET/PUT、OSS 内网 Endpoint 改写、分段 .olean 与批量上传
│       ├── dep_resolver.py         # 官方社区依赖解析（本地硬链接命中 / 远端 OSS 拉取 / 冷依赖补编回填）
│       ├── mock_executor.py        # 无 Lean 环境端到端测试用确定性 Mock 执行器
│       ├── compiler.py             # 纯 `lean` 动态 DAG 编译器 + OOM / ZRAM 抖动阶梯降级与断点续编
│       ├── leck_runner.py          # `LeckRunner`：`leck match` / `leck goal` / 预编译审计与 OOM 重放退避
│       ├── leck_bundle.py          # Leck 存储布局、基线标识、记录索引与原子 `.leck.tar.{gz,zst}` 打包/安装
│       ├── leck_progress.py        # `@leck-progress` JSONL 实时流式进度、OOM 阶梯计算与诊断格式化
│       ├── PrecompiledAudit.lean   # 预编译 `.olean` 提交的定理/公理/环境审计脚手架
│       ├── sandbox.py              # Linux `systemd-run` cgroup v2 硬墙（含 PSI+Swap 抖动监测、512M 栈、TasksMax=4096）
│       ├── cache.py                # 共享本地缓存（原子写入、硬链接复用、上传 Pin 保护与 LRU 回收）
│       ├── sysinfo.py              # 宿主机 CPU/RAM/ZRAM/Slice/Disk 遥测
│       └── preflight.py            # Worker 启动预检
├── ui/                             # Vue 3 + TypeScript + Vite 集群状态与管理面板
├── tools/
│   ├── mock_web_backend.py         # 本地联调用实验 Web 后端（对接 /ci/v4/*）
│   ├── prewarm_cache.py            # 低优先级自底向上拓扑 .olean 预热器
│   └── archive/                    # 已完成的一次性历史迁移脚本归档（不再用于日常运维）
├── deploy/                         # master.prod.toml / worker.toml / nginx / systemd / slice / zram-compact 模板
├── scripts/                        # bootstrap.sh / update.sh（支持 --ref <tag> / --role，必须 LF 换行）
├── docs/                           # architecture.md / deployment.md / web-api-spec.md / technical-report.md
└── tests/                          # 38 个测试文件、280+ 项单元与端到端异步测试
```

---

## 3. 现网生产拓扑速查（双机集群现状）

| 组件 / 节点 | 现网真实配置 | 说明 |
| --- | --- | --- |
| **Master + 重算主节点 (`goldbach-ci-hz-g9ae`)** | 阿里云杭州 ECS（32C / 128 GiB RAM），运行 `goldbach-ci-master`（`OOMScoreAdjust=-900`）+ `grh` / `statement` Workers | 宿主机护栏 `goldbach-ci-workers.slice`（`MemoryHigh=86G / MemoryMax=92G`）+ `zram0`（`mem_limit=24G`）+ 5 分钟 `goldbach-zram-compact.timer`；OSS 走同地域免费 `-internal` 内网 Endpoint |
| **XUPT 快车道节点 (`goldbach-main-ci`)** | XUPT 校园网（48C Xeon Gold 6330 / 251 GiB RAM），运行多实例 `xupt-std-*` 快车道 Worker | 宿主机护栏 `MemoryHigh=192G / MemoryMax=204G` + `zram0 mem_limit=32G` + 5 分钟 ZRAM 压缩；纯出站 HTTPS 连接 Master |
| **代码与运行时目录** | `/opt/goldbach-ci-v4`、`/etc/goldbach-ci-v4`、`/var/lib/goldbach-ci-v4` | 老 CI v3 服务/定时器/Docker 容器已全部停用清零 |
| **公网面板与控制面** | 公网面板 `https://monitor.goldbach.tech/`（`/admin` Bearer 鉴权，`/ci/`、`/api/worker/`、`/api/storage/`、`/metrics` 均 `404`） | 详见 [docs/deployment.md](docs/deployment.md) |
| **工具链与统一基座** | `lean v4.36.0`、`leck` / `leck-worker v0.5.3`（修复深层 `@Nat.rec` / `let rec` 栈溢出与进度流）；统一全量只读底座 `/var/lib/goldbach-ci-v4/base` | 所有 Worker 共享同一份全量底座，消除 `standard` / `grh` 基座分裂 |
| **GitHub 归档认证** | GitHub App `#5932842` / Installation `#186036038` / `/etc/goldbach-ci/github-app.pem` | 目标仓 `CGandGameEngineLearner/goldbach-proofs` (`main`)，Merge Train 含冲突退避重试与孤儿 PR 自动清理 |
| **OSS 缓存布局** | Bucket `ai4s-artifacts-hz-69e8sdcn`（`cn-hangzhou`） | 前缀 `maintenance/goldbach-main/ci-v4/artifacts/<ModPath>/{key}.{olean[.zst],leck.tar.{gz,zst}}`，Zstd Level-4 压缩 + 双模兼容读 |

---

## 4. 常用运维命令速查

```bash
# 按 Release Tag 或最新 main 一键滚动升级（自动处理 git 代理 + uv 直连 + check-config + 重启）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh                  # 升级到最新 main（master + workers）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref v4.6.0     # 升级/回滚到指定 tag
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --role master    # 仅升级重启 Master（<1s 无感）
sudo bash /opt/goldbach-ci-v4/scripts/update.sh --role worker    # 仅升级 Worker 节点

# 签发新 Worker JWT
set -a && source /etc/goldbach-ci-v4/master.env && set +a
/opt/goldbach-ci-v4/.venv/bin/goldbach-ci master issue-token \
  --config /etc/goldbach-ci-v4/master.toml --worker-id std-2 --tier standard --trust trusted --days 365 \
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
uv run pytest -q

# 4. 确认 scripts/*.sh 与 deploy/scripts/*.sh 在 Git 索引中保持 LF 换行（无 CRLF）
git ls-files --eol scripts/ deploy/scripts/
```
