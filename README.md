# Goldbach CI v4 (`v4.6.0`)

> **专为大规模 Lean 4（`v4.36.0`）数学形式化证明打造的分布式弹性核验集群**  
> 支撑 [Goldbach-Proofs](https://www.goldbach.tech) 协作证明平台 · 零 Jenkins · 零 Docker · 零 `native_decide` 独立内核重放

---

## 30 秒看懂这是什么

在哥德巴赫猜想协作证明平台上，每天都有大量人类研究者与 AI Agent 提交动辄**数万行代码、上百个模块、几十 GiB 内存峰值**的 Lean 4 数学证明。传统 CI（GitHub Actions / Jenkins + Docker）在这种“超重型形式化编译 + 纯内核核验”场景下很容易内存炸穿、缓存抖动或彻底卡死。

**Goldbach CI v4** 是一套从零重写的专用核验基础设施：

- **干掉 Jenkins 与 Docker**：轻量 FastAPI Master（重启 < 2 秒、零中断在跑任务）+ 原生 Linux `systemd-run` / `cgroup v2` 毫秒级沙箱。
- **可控 ZRAM 气囊 + 主动 PSI 抖动护栏**：针对 Lean 堆“脉冲尖峰 + 高可压缩率”特点，采用 **`zstd zram`（`mem_limit` 硬顶 + 5 分钟定期 compact）+ `cgroup v2` 双层护栏 + per-worker PSI/Swap 抖动监测**，既扛得住短时内存尖峰，又能在持续 swap 死抖时主动降档（2 分钟）或快速回退（5 分钟 `1j1t` 0 产出），绝不拖死宿主机。
- **128 分片 DAG 并行 + 1,024 外部引用闭环**：支持统一全量只读基座、拓扑并行编译、**断点保留 `.olean` 的 OOM 自动降档**（`8j1t → 4j1t → 2j1t → 1j1t`）、Zstd Level-4 压缩缓存、可信预编译 `.olean` 快车道，以及 **`leck v0.5.3`** 独立 Rust 内核重放与秒级题面核验（`leck goal` + `goal-env` 快照）。
- **5 分钟热插拔外部算力**：Worker 彻底 **Zero-Git、零 GitHub 私钥、零 OSS 密钥**，仅凭一颗无状态 JWT 单向 HTTPS 接入；洪峰期可随时拉起按量云主机或高校闲置机“秒跟团”，过峰优雅排空退场。

### 现网实战成绩单（上线首周实测）

| 指标 | 实测成绩 |
| --- | --- |
| **累计处理 / 通过任务** | **2,269** 笔核验 · **1,921** 笔 `ACCEPTED`（单小时洪峰 **201** 笔） |
| **全局内容寻址缓存命中率** | **98.8%**（`9,649` 命中 / `121` 未命中，同机 `0ms` 硬链接复用） |
| **单题实测最高峰值通关** | **79.2 GiB**（RAM + zram，突破 64 GiB 物理红线稳过） |
| **满编 128 分片证明实测** | **128 文件** 总耗时 **8.4 分钟**、峰值压至 **2.79 GiB** |
| **跨模块传递依赖复用** | 单入口文件复用 **187 个社区模块** 闭包，峰值仅 **1.0 GiB** |
| **在线弹性实战** | 阿里云杭州主节点 + XUPT 高并发快车道协同运行，跨云外部节点数分钟热并网 |

---

## 一张图看懂系统架构

```mermaid
flowchart LR
    Web["goldbach-web\n(研究台控制面)"] -->|"HTTPS /ci/v4/jobs\n+ HMAC Webhook"| Master["CI v4 Master\n(FastAPI + SQLite WAL)"]
    Master -->|"GitHub App\nMerge Train"| Repo["goldbach-proofs\n(bare mirror + main)"]
    Master <-->|"预签名 URL (Zstd)\n(.tar.gz / .olean / .leck)"| OSS["阿里云 OSS\n内容寻址缓存池"]
    Master <-->|"单向 HTTPS 长轮询\n+ 无状态 JWT"| W1["主力重算节点\n(g9ae: GRH + STMT)"]
    Master <-->|"同协议跨机协同"| W2["高并发快车道 / 外部支援\n(XUPT std / 云按量节点)"]
    W1 --- Cache["同机共享缓存\n(0ms 硬链接 + goal-env 快照)"]
    W1 --- Zram["双层 cgroup v2 护栏\n+ ZRAM 气囊 & PSI 抖动保护"]
```

---

## 文档导航（按领域独立拆分）

所有详细文档均整理在 **[`docs/`](docs/README.md)** 目录中，按你的兴趣或角色直接点进对应文件：

| 文档 | 领域 | 推荐阅读对象 | 你能在这里看到什么 |
| --- | --- | --- | --- |
| 📊 **[docs/technical-report.md](docs/technical-report.md)** | **技术实战复盘报告** | **所有人 / 凑热闹围观 / 研究者** | 完整工程故事：为什么扔掉 Jenkins+Docker、zram 气囊原理、79.2 GiB 顶分局战绩表、AIMD 并发与夜间洪峰实录（同步发布于 [Discussion #9296](https://github.com/CGandGameEngineLearner/goldbach-proofs/discussions/9296)） |
| 🏗️ **[docs/architecture.md](docs/architecture.md)** | **系统架构设计** | CI 开发者 / 架构师 | Master & Worker 解耦模型、Worker 7 端点协议、五段独立超时预算、内容寻址 Zstd 缓存、OOM/PSI 退避阶梯、`leck v0.5.3` 重放与预编译快车道、Commit Pinning 与自动滚动升级 |
| 🔌 **[docs/web-api-spec.md](docs/web-api-spec.md)** | **技术与接口规范** | `goldbach-web` / CLI / 监控接入方 | `/ci/v4/*` 完整 REST 接口、Policy v4 静态守卫红线、`compile_profile`、`check_statement`、`status × phase` 状态矩阵、HMAC-SHA256 Webhook 验签与全量错误码 |
| 🚀 **[docs/deployment.md](docs/deployment.md)** | **部署与弹性运维手册** | 运维工程师 / 外部算力支援方 | Linux 生产一键初始化、`zram`（`mem_limit` + `compact`）与 `slice` 调优、systemd 模板、5 分钟免密钥接入外部临时 Worker、零中断升级与排障指南 |
| 🤖 **[AGENTS.md](AGENTS.md)** | **开发与协作规范** | 代码贡献者 / AI Agent | 仓内模块边界、前端 Vue 3 重编译规范、测试命令与跨仓契约检查清单 |

> 旧版 v3（Jenkins + Docker）已冻结归档在 [`frozen`](https://github.com/Goldbach-Proofs/goldbach-ci/tree/frozen) 分支与 Release `3.0.0-frozen`。

---

## 快速上手（开发机本地跑通）

前置条件：仅需安装 [`uv`](https://docs.astral.sh/uv/)（Python 3.14 由 `uv` 自动管理；生产部署**不需要** Node.js，Vue 3 管理面板已预编译内置在 `src/goldbach_ci/master/static/`）。

```bash
# 1. 安装依赖与 Python 3.14 虚拟环境
uv sync --extra dev

# 2. 静态代码检查
uv run ruff check src tests tools

# 3. 运行全量单元测试与异步端到端集成测试（280+ 项）
uv run pytest -q
```

### 常用 CLI 速查

```bash
# Master：预检配置 / 启动服务 / 签发无状态 Worker JWT
goldbach-ci master check-config --config /etc/goldbach-ci-v4/master.toml [--no-remote]
goldbach-ci master run          --config /etc/goldbach-ci-v4/master.toml [--dev]
goldbach-ci master issue-token  --config /etc/goldbach-ci-v4/master.toml \
                                --worker-id grh-1 --tier grh --trust trusted --days 180

# Worker：环境预检 / 启动节点
goldbach-ci worker check        --config /etc/goldbach-ci-v4/worker.toml
goldbach-ci worker run          --config /etc/goldbach-ci-v4/worker.toml [--skip-preflight]
```

> 生产环境完整部署步骤、密钥注入红线与外部算力接入教程请直接查看 **[docs/deployment.md](docs/deployment.md)**。

---

## 仓库目录速览

```text
goldbach-ci/
├── README.md                  # 项目门面入口（本文件）
├── docs/                      # 分领域文档中心
│   ├── README.md              # 文档总索引
│   ├── technical-report.md    # 实战复盘报告（Discussion #9296 归档）
│   ├── architecture.md        # 系统架构与内部机制设计
│   ├── web-api-spec.md        # 对外 REST API、Policy 与 Webhook 规范
│   └── deployment.md          # Linux 生产部署、zram 与弹性扩容手册
├── src/goldbach_ci/
│   ├── master/                # FastAPI Master、分域路由、SQLite WAL、调度器、GitHub App Merge Train
│   ├── worker/                # Zero-Git Worker（agent / transfer / dep_resolver / compiler / leck_* / sandbox）
│   └── shared/                # 配置模型、Policy v4 静态预检、协议 Schema、内容寻址哈希与源码解析
├── ui/                        # Vue 3 + Vite 实时监控与运维管理面板源码
├── tools/                     # mock_web_backend.py / prewarm_cache.py / archive/（历史迁移脚本归档）
├── deploy/                    # 生产 TOML / env / systemd / slice / zram-compact / Nginx 配置模板
├── scripts/                   # bootstrap.sh / update.sh 初始化与滚动升级脚本
└── tests/                     # 38 个测试文件（280+ 项单元、API、缓存、题面、抖动护栏与升级安全测试）
```
