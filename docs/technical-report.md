# Goldbach CI v4 技术实战报告：从历史遗留瓶颈到 1 TiB zram 气囊、自适应并发与在线弹性集群

> **作者**：ZNH ([`@kingsznhone`](https://github.com/kingsznhone)) · [`@Crescent12138`](https://github.com/Crescent12138) · `gemini-4-neon`  
> **发布日期**：2026-12-10  
> **讨论区原文**：[`CGandGameEngineLearner/goldbach-proofs#9296`](https://github.com/CGandGameEngineLearner/goldbach-proofs/discussions/9296)  
> **适用仓库**：[`Goldbach-Proofs/goldbach-ci`](https://github.com/Goldbach-Proofs/goldbach-ci) · [`CGandGameEngineLearner/goldbach-proofs`](https://github.com/CGandGameEngineLearner/goldbach-proofs)
>
> **现网进展补充（`v4.2.8`）**：报告第七节中的第 1 项（`leck v0.4.0` + `leck goal` + `goal-env` 快照 + Commit SHA Pinning + 混跑门控 + 本地磁盘漂移自动滚动重启 + `log_retention_days = 0` 永久保留日志）已于同日随 `v4.2.6`～`v4.2.8` 正式合入主干并零中断上线。

过去几天，随着哥德巴赫猜想协作证明进入高难度深水区（单题 4,800～6,200+ 分的解析数论与大规模有限计算证明频频落地），我们的核验基础设施完成了向 **Goldbach CI v4 (`4.2.x` -> `4.5.x`)** 的全面切换与多轮极限实战打磨。

上线至今短短几天内，CI v4 已累计处理 **2,269 笔**核验任务、正式通过 **1,921 笔**，全局缓存命中率达到 **98.8%**（`9,649` 命中 / `121` 未命中），稳稳接住了 **108 笔**超过 10 个文件的多模块重型工程证明与单小时 **201 笔**的突发洪峰。这篇报告系统复盘 CI v4 如何彻底解决 v1/v2/v3 的历史遗留问题，以及我们在**分片与复用、zram 内存气囊、并发 AIMD 探索、实时弹性扩缩容与外部算力接入**上的工程实践。

---

## 一、历史痛点：CI v1 / v2 / v3（以及 Jenkins + Docker）为什么扛不住今天的证明规模？

在 v4 之前，平台先后经历了 GitHub Actions（v1/v2）和 **Jenkins + Docker 容器化**集群（v3）时代。当社区证明从几百行小引理进化到动辄数万行、几十 GiB 内存的重型证明时，旧架构不仅被证明规模击穿，更被 Jenkins 和 Docker 自身的厚重历史包袱拖进了泥潭：

1. **Jenkins：为传统软件构建设计的“重型恐龙”，完全水土不服**
   - 笨重的 JVM Controller + 晦涩的 Groovy Pipeline + 插件生态，本身就要白吃数 GiB 内存，每次改一点调度策略或排障都要在十层 Groovy 栈里捞日志；
   - 队列状态、Agent 连接与运行中 Pipeline 深度绑死——**想给 Master 升个小版本都不敢轻易重启**，更不可能实现“文件级 DAG 断点 OOM 退避”“按任务实时推送编译进度”“给官方自动装配插队”或“5 分钟免密钥接入外部临时支援节点”。
2. **Docker 容器化：在重型 Lean 计算场景下的“纯税”**
   - 早期为了环境隔离在每台机器上套了 Docker，结果在 60+ GiB 内存、上万个 `.olean` 文件的 Lean 编译场景里全是反噬：**几十 GiB 的镜像与卷分发成本、OverlayFS 写放大与缓存抖动、无法零拷贝跨容器硬链接复用本地缓存**；
   - 更糟的是多了一层 Docker Daemon 中间商：想要精细联动宿主机的 `cgroup v2`（比如单进程 `MemoryMax` + `MemorySwapMax` 精确配比、主线程栈 `LimitSTACK=512 MiB`、以及全机共享 `slice` 兜底），每次都要跟容器运行时和权限模型搏斗，出问题时僵死子进程还极难干净回收。
3. **“2 MiB 单体雷霆大证明”死局**：早期单文件提交模式逼迫选手把几万行证明与大表全塞进一个 `.lean` 文件。单文件无法多核文件级并行编译，一旦中途 OOM 或超时就必须从第 1 行重头再来，单题动辄卡死数小时。
4. **重 Git 耦合与缺乏全局内容寻址复用**：每个旧 Agent 都要维护完整 Git 仓库与凭据，切分支、拉大仓、清工作区 I/O 锁竞争严重；历史已通过的社区定理在不同节点间反复冷编译，高分“合体证明”被迫内联前人代码重复造轮子。
5. **物理内存硬墙与僵化调度**：重型 Lean 4 `decide +kernel` / 巨型 FFT / 区间筛法呈现剧烈的瞬时内存尖峰（Spike），一旦撞墙就被 `SIGKILL`；固定并发参数既无法贴合证明形状，也扛不住新题放出时的突发洪峰。

---

## 二、解耦与去重：干掉 Jenkins 和 Docker，拥抱 Master + 原生 `systemd-run` 沙箱

CI v4 的第一刀，就是**彻底扔掉 Jenkins 与 Docker**，把架构削到只剩最锋利的骨头：

```mermaid
flowchart LR
    Web["goldbach-web 控制面"] -->|"HTTPS /ci/v4/jobs"| Master["CI v4 Master (FastAPI + SQLite WAL)"]
    Master -->|"GitHub App Merge Train"| Repo["goldbach-proofs (bare mirror + main)"]
    Master <-->|"预签名 URL (.tar.gz / .olean / .leck)"| OSS["阿里云 OSS 内容寻址缓存池"]
    Master <-->|"单向 HTTPS 长轮询 + 无状态 JWT"| W1["主集群 Worker (systemd-run + cgroup v2)"]
    Master <-->|"同协议 5 分钟热接入"| W2["外部临时支援 Worker (高校 / 赞助 / 按量节点)"]
    W1 --- LocalCache["同机共享只读缓存 (0ms 硬链接复用)"]
    W1 --- Slice["cgroup v2 双层护栏 + zstd zram 气囊"]
```

- **用轻量 FastAPI + SQLite WAL 取代 Jenkins**：Master 只做静态预检、任务调度、OSS 预签名和 GitHub App Merge Train，**零 JVM、零 Groovy、零 Lean、零重算力**；重启 Master 仅需 **< 2 秒**，在跑的所有 Worker 断线自动无感续传心跳与日志，彻底告别“升级调度器必杀在跑构建”的噩梦。
- **用原生 Linux `systemd-run` + `cgroup v2` 取代 Docker**：每个 `lean` 与 `leck` 进程直接由内核原生瞬态单元拉起，以非特权 `goldbach-sandbox` 用户运行，配合 `ReadOnlyPaths` / `ReadWritePaths` 精确隔离目录与 `LimitCORE=0` / `TasksMax=4096` / `LimitSTACK=512 MiB` 硬限——**0 镜像体积、0 OverlayFS 写放大、毫秒级启动、内核级 OOM 精准捕获与瞬间回收整棵进程树**，彻底甩掉 Docker Daemon 这层累赘！
- **Worker 彻底 Zero-Git / 零敏感凭据**：Worker 不持有 GitHub App `.pem` 私钥，不持有 OSS AK/SK，本地不维护任何 Git 仓库，只认一颗由 Master 签发的**绑定 `worker_id`、`tier` 与有效期的无状态 JWT**，通过单向 HTTPS 长轮询领单。
- **两级内容寻址缓存（命中率 98.8%）**：每个模块的 `.olean` 和 `.leck.tar.gz` 以 `(toolchain, module_sha256, transitive_deps_sha256)` 为键存入 OSS；甩掉 Docker 之后，同机多 Worker 直接共享宿主机本地 `cache_dir`，通过文件系统硬链接实现 **0ms 跨 Worker 瞬时复用**。

---

## 三、终结“2 MiB 单体雷霆大证明”：128 文件分片 DAG + 1,024 外部引用闭环

我们从协议层与核验器层双向破局，把“写一个 2 MiB 巨型单体文件”彻底变成“写一个模块化、可并行、可复用的数学工程”：

### 1. 强制模块化分片：从 `128 KiB × 64 分片 / 8 MiB` 演进到 `128 KiB × 128 分片 / 16 MiB`
- 这套多文件分片思路最早由 [`@Crescent12138`](https://github.com/Crescent12138) 搭建原型并在控制面与核验链路上打通雏形——初版设定为**单文件 128 KiB、最多 64 个分片、最大 8 MiB 压缩包**；随后在 CI v4 实战中进一步扩容至**单文件 128 KiB、最多 128 个结构化 `.lean` 文件、总上限 16 MiB**，由 `DagCompiler` 按拓扑 DAG 自动并行编译每个模块。
- **直接收益**：
  - 原本单核硬啃的 2 MiB 单体大证明，拆成 60～128 个独立分片后，可以在 16 核 GRH 容器里实现真正的**多文件并行编译**；
  - 哪怕某个重型分片触发 OOM 退避，**前面已经编好的分片 `.olean` 会完整保留**，彻底告别“跑了 1 小时撞墙后从零重来”。
- **线上实测**：目前最高已通过单笔 **128 文件**满编工程证明——`@astrumnya` 提交的 `L-goldbach-kc-target-thm12-existence`，**128 个文件总耗时仅 8.4 分钟，峰值内存压在惊人的 2.79 GiB**！

### 2. 外部依赖闭包上限跃升：`128 → 1,024`（`v4.2.4`）
- 随着社区沉淀数千条已核验定理，很多高分“合体证明”需要同时引用多位前辈的多文件前置结果，旧的 `128` 传递依赖上限迫使选手复制粘贴代码重新编译。
- 我们在 `v4.2.4` 中全链路打通了 **`MAX_EXTERNAL_CLOSURE = 1024`**（含 Worker 侧 128 项分批 `/cache-get` 与协议扩容）：现在只需 `import Conjectures.*`，CI 自动从缓存池拉取完整传递闭包。
- **线上实测**：上线当天，已有选手突破旧 128 限制——`@jingmikun` 的 `L-goldbach-kc-shift-cor73-sum-over-multipliers` 仅用 **1 个入口文件**，直接复用 **187 个社区模块**的传递依赖闭包，峰值内存约 **1.0 GiB** 丝滑过审！

---

## 四、把 256 GiB 服务器当 1 TiB 用：zstd zram 气囊 + 双层 cgroup v2 错峰抗 128 GiB Spike

这是整个 CI v4 硬件压榨中最巧妙、也最立竿见影的一笔设计。

先看一组**同一台 256 GiB 物理机**在旧架构与新架构下的硬核对比：

| 对比维度（同一台 256 GiB 物理机） | 旧 v3（Jenkins + Docker） | 新 v4（原生 `systemd-run` + zstd zram 气囊） |
| --- | --- | --- |
| **可分配槽位** | **仅 `2 × 48G` GRH + `4 × 16G` STD**（共 6 槽） | **常驻 `8 × GRH` + `1 × STMT`，洪峰热扩至 `16 × GRH`** |
| **单槽内存天花板** | GRH 硬顶 **48 GiB** / STD 硬顶 **16 GiB** | 单槽 **64 GiB RAM + 64 GiB zram = 128 GiB**（**2.67×**） |
| **总名义可用算力/内存** | 160 GiB 静态切死，稍有波动就捉襟见肘 | 251G RAM + 768G zram ≈ **1 TiB 逻辑气囊**，错峰复用 |
| **遭遇 60～80 GiB 大证明** | 超过 48 GiB 直接 OOM 秒杀，连入场券都没有 | 最高 **79.2 GiB** 实测稳过，且同期其余容器零受影响 |

在旧 Jenkins + Docker 时代，为了给 JVM、Docker Daemon、OverlayFS 留足保守冗余且没有内存压缩气囊，256 GiB 机器被迫静态硬切，可用资源捉襟见肘——**GRH 只敢给 2 个 48 GiB 槽位，STD 只敢给 4 个 16 GiB 槽位**。放到今天，下面表格里几乎所有顶分局大证明在 48 GiB 红线前都会直接团灭。

### 1. 洞察：Lean 4 重型证明的内存画像是“脉冲尖峰 + 高可压缩率”
- 观测大量重型证明的 RSS 曲线后我们发现：多数多文件证明 90% 的时间只占 10～30 GiB，但在某些关键引理展开、大整数归约或 `leck` 内核重放阶段，会突然冲出一个持续几分钟的 **60～80+ GiB 尖峰（Spike）**。
- 更关键的是，Lean elaborator 堆内存里充斥着大量重复 AST、结构体指针、稀疏表与 `.olean` 镜像，实测用 **`zstd`** 压缩时，**压缩比稳定在 ~2.6× 以上**（线上实测 `2.4 GiB` 原始页压缩后仅占 `925 MiB` 物理内存！）。
- 如果直接给磁盘 Swap，一旦换出就会因为磁盘随机 I/O 抖动把编译拖慢 10 倍；但如果不给气囊，物理内存一撞 64 GiB 墙就被 `OOM Killer` 功亏一篑。

### 2. 架构：768 GiB 纯内存 zstd zram 气囊 + 双层 cgroup v2 护栏
在主力宿主机 `goldbach-main-ci`（**48 核 / 251 GiB 物理内存**）上，我们构建了“**物理内存 + zstd 压缩内存气囊 + 零磁盘抖动**”的三级内存体系：

| 层级 | 配置参数 | 实际角色 |
| --- | --- | --- |
| **物理 RAM** | `251 GiB` | 常规热工作集，全速零开销运行 |
| **zram 气囊** | `/dev/zram0` (`512G`, `zstd`, 48 streams, prio `100`) + `/dev/zram1` (`256G`, `zstd`, 48 streams, prio `100`) = **`768 GiB`** | 纯内存内高速压缩吸收 Spike；251G RAM + 768G zram ≈ **1 TiB (`1,026 GiB`) 逻辑空间** |
| **磁盘兜底** | `/swap.img` (`8G`, prio `-2`) | 仅极端兜底，**现网实测使用量 `0 B`** |
| **单容器护栏 (`systemd-run`)** | GRH 档位：`MemoryMax = 64 GiB` + `MemorySwapMax = 64 GiB` + `LimitSTACK = 512 MiB` | **单容器可稳扛高达 `128 GiB` 的内存尖峰**，同时消除深层递归栈溢出 |
| **宿主机总护栏 (`goldbach-ci-workers.slice`)** | `MemoryHigh = 205G` / `MemoryMax = 230G` / `MemorySwapMax = 448G` | 锁死 OS、Master、页缓存与运维通道的安全底线，杜绝整机失联 |

### 3. 错峰复用效果与真实战绩
多个容器同时跑证明时，峰值在时间轴上天然**错峰**——A 容器冲 75 GiB 时 B/C/D 容器可能正处在 15 GiB 的常规阶段或单核重放阶段。借助共享 zram 气囊，**单台 256 GiB 宿主机稳稳支撑起 8～16 个 GRH 容器并发运行，且单容器最高可直接扛住 128 GiB Spike**。

以下是 CI v4 近期**真实突破 44～79 GiB 峰值并成功 `ACCEPTED`** 的代表性高分大证明（按峰值内存排序）：

| 贡献者 | 任务 ID | 文件数 | 外部闭包 | 编译档位 | 峰值内存 (RAM+zram) | 总耗时 |
| --- | --- | ---: | ---: | :---: | ---: | ---: |
| `@blitzcolo` | `L-goldbach-cut-1456d31ee3f0184895bdb826` | 64f | 9 | `auto` | **79.2 GiB** | 120.8m |
| `@yangtakeshi` | `L-goldbach-cut-1456d31ee3f0184895bdb826` | 63f | 9 | `auto` | **78.8 GiB** | 120.7m |
| `@wanyank` | `L-goldbach-cut-1e6f865cb896baafce502f88` | 64f | 9 | `auto` | **70.9 GiB** | 116.9m |
| `@wanyank` | `L-goldbach-cut-3b988bfb9a3e2806b0548bb9` | 106f | 125 | `auto` | **64.2 GiB** | 139.9m |
| `@hansontang` | `L-goldbach-cut-a31d1c027f364c492c7a3a4d` | 61f | 64 | `auto` | **64.0 GiB** | 112.1m |
| `@xiyveyveyve` | `L-goldbach-cut-ebd65971772cd0960bdbc27c` | 57f | 9 | `auto` | **57.4 GiB** | 161.1m |
| `@1t1b5i7` | `L-goldbach-cut-1e6f865cb896baafce502f88` | 65f | 40 | `auto` | **52.3 GiB** | 58.0m |
| `@yxydw98` | `L-goldbach-cut-10797a62cd6af1a82d2f6e56` | 43f | 15 | `auto` | **44.4 GiB** | 186.3m |

可以看到，**前 5 笔全部突破了传统 64 GiB 物理红线（最高达 79.2 GiB）**——在旧架构下它们全都会在最后一刻 OOM 惨死，而在 v4 zram 气囊保护下，全部稳稳通关！

---

## 五、并发 AIMD 探索与社区顶分局高手的“双向奔赴”

给足了内存气囊，下一个核心命题就是：**如何找到吞吐率与内存峰值的最优并发平衡？**

### 1. 实战中砍掉 `4t` 与强制 `j × t ≤ cpu_cap`
- 早期我们尝试过 `8j4t` / `4j4t`（单 Lean 进程 4 线程），但在复盘多笔重型计算 OOM 案例后发现了一个关键事实：**Lean 4 绝大多数单文件重型核验只能有效利用到 `2t`**；开 `4t` 几乎不提速，反而让每进程多吃一套线程栈与 GC 缓冲区，并且造成严重 CPU 超售。
- 因此从 `v4.2.1` / `v4.2.2` 起，全线砍掉了 `4t` 档位，并严格执行 **`j × t ≤ cpu_cap`**（16C GRH 容器从 `8j2t` 起步，8C 容器从 `4j2t` 起步）。

### 2. OOM 自适应退避（向完整 AIMD 演进）
- CI v4 的 `DagCompiler` 内置了类似 TCP 拥塞控制的**乘性减（Multiplicative Decrease）阶梯**：
  ```text
  8j2t  ──(OOM)──▶  4j2t  ──(OOM)──▶  2j2t  ──(OOM)──▶  2j1t  ──(OOM)──▶  1j1t
  ```
- 一旦并行批次中任意子进程撞到 cgroup 内存墙，调度器立刻中止当前同批未完成进程、**完整保留之前已编译落盘的 `.olean`**，并沿着阶梯自动降档续编。仅过去几天内就已有 **3 笔**本该直接报废的大型证明依靠 `[OOM-BACKOFF]` 死里逃生、最终 `ACCEPTED`。
- **关于完整 AIMD（加性增 + 乘性减）的探索**：当前阶段“只降不升”的 MD 策略优先保证了极端重型证明的确定性通关；下一步我们计划引入带稳定窗口的内存感知探测——当某轮编译在低档位连续多模块稳定且峰值低于水位线时，尝试温和加性回升并行度（AI），在“不撞墙”与“极速跑完长尾小模块”之间拿到更优帕累托前沿。

### 3. 全链路 `--compile-profile` 与顶分局高手的极致工程配合
- 再聪明的自动降级，也比不上作者本人对自己证明 DAG 形状的先验认知——如果某位高手清楚自己 60 个分片里每个都要吃 18 GiB，默认 `8j2t` 起步就意味着白白先撞一次 OOM 墙。
- 我们打通了 **CLI (`goldbach_cli v2.6+`) → Web (`control_plane`) → CI v4 (`DagCompiler`)** 的全链路并发声明（支持 `auto` / `8j2t` / `8j1t` / `4j2t` / `4j1t` / `2j2t` / `2j1t` / `1j1t`）。
- **上线当天已有 19 笔高难证明由选手主动申报 profile（如 `2j2t` 8 笔、`1j1t` 7 笔、`4j2t` 2 笔）一次贴地过关！**
- 更令人赞叹的是社区顶分局高手们在算法与工程侧的主动配合：
  - 将巨型有限计算拆成 60～128 个算力均衡的分片，避免单核长尾木桶效应；
  - 针对 Lean 4.36.0 内核采用 GMP 非移位算术优化、串行控峰的巨型 FFT 内存编排、甚至离散对数群卷积等硬核算法优化；
  - 主动避开高并行撞墙风险，配合 `--compile-profile` 与增量外部引用。  
  正是**基础设施的工程兜底 + 社区高手的极限算法优化**双向奔赴，才接连拿下了这一批高分硬骨头。

---

## 六、双维度弹性实战：跨云外部临时支援 & 本机可控超售热扩缩容

连续两个晚上的真实洪峰，刚好把 CI v4 的**横向跨机支援**和**纵向本机超售**两种弹性能力全验了个透：

### 1. 昨晚实战（2026-12-08 晚）：4 台腾讯云 EPYC 外部临时支援“秒跟团”
- **战况**：昨晚一批 **4,000+ 分巅峰大计算证明**集中爆发，全是真吃满 CPU 与几十 GiB 内存的重型硬仗，单台主力机物理算力瞬间拉满。
- **解法**：依托 v4 的 **Zero-Git + 无状态 JWT + 单向 HTTPS 长轮询 + OSS 预签名缓存**架构，我们当场按量拉起了 **4 台腾讯云 AMD EPYC 云主机**作为外部临时支援 Worker——**不需要配 GitHub 私钥，不需要配 OSS AK/SK，不需要做整仓 Git Clone，也不需要反向打通公网端口**；发过去一份 `worker.toml` + 一颗带 `tier` 与有效期的 JWT，几分钟内直接并网“秒跟团”吃掉重型大计算！
- **撤离**：洪峰打完后直接在 Master 标记 `drain`（或 JWT 到期失效），4 台腾讯云支援机跑完手头最后一单即干净退场释放，零状态残留、零密钥泄露风险。同理，高校实验室空闲机、社区赞助算力也都可以用同一套机制随时热插拔支援。

### 2. 今晚实战（2026-12-09 晚）：本机手工拉高可控超售，热开 8 个 GRH 18 分钟清空 118 排队
- **战况**：23:00 左右，新放出的 `alpoge-route-*` 题组引发全站 20+ 名选手集中提交，排队瞬间飙升至 **118 笔**，但细看队列构成——**其中 95+ 笔都是 15～30 秒就能编完的单文件小证明**；与此同时，常驻的 8 个 GRH 槽位里有 7 个正被**低内存占用、单核慢跑**的 230～339 外部依赖 `leck kernel replay (1j/1t)` 占着，48 核宿主机此时 `load` 仅 **2.4**、可用内存高达 **179 GiB**！
- **解法**：既然重放任务基本不吃 CPU 也不吃大内存，完全没必要花钱开外部云主机——我们直接在主力宿主机上手工拉高可控超售倍率，用 `goldbach-ci master issue-token` 秒级签发凭证，在**不重启 Master、不打断任何一笔在跑证明**的前提下，两波热拉新开了 **8 个 GRH 容器**（`grh-9..12` → `grh-13..16`，集群瞬间从 `8 → 12 → 16 GRH`）专门消化排队的轻量小证明！
- **战果**：短短 4 分钟排队就从 `118 → 48`，**约 18 分钟彻底清零至 `queued = 0`**（23:00 至今 1 小时内共核验完成 **201 笔**、通过 **169 笔**）；全程 48 核最高 load 仅 `15.3`，可用内存始终保持 **`163+ GiB`**！
- **零误杀优雅缩容**：峰值回落后，立刻对 `grh-13..16` 下发 `drain_requested = 1` + `SIGTERM`（systemd 配置 `KillMode=process`, `TimeoutStopSec=18000`）：空闲节点秒停，正在编到 `7/10` 的节点稳稳跑完交卷后再自动退出，零中断、零算力浪费。

---

## 七、后续演进方向

接下来我们将在不打断现网证明的前提下，继续推进三项升级：
1. **平滑切流 `leck v0.4.0` + `goldbach-ci 4.2.6+`**（✅ 已于 `v4.2.8` 完成落地）：全面启用 `leck goal` 与只读 Mathlib `goal-env` 快照缓存、Commit SHA Pinning、混跑版本门控、本地磁盘漂移自动滚动重启以及永久日志留存。
2. **智能调度防饥饿**：在统一 GRH 算力池中探索“快慢车道保留槽（防长尾重放饿死轻量小题）”与“单题并发上限”。
3. **完整内存感知 AIMD**：在现有 OOM 乘性减（MD）基础上探索安全窗口内的加性增（AI），进一步缩短大型多文件证明的端到端墙钟时间。

感谢所有在顶分局并肩作战、不断给 CI 压力测试和宝贵反馈的社区贡献者！欢迎在讨论区继续交流优化思路，也欢迎有闲置 Linux 算力的朋友随时加入临时支援 Worker 队列。

---
*Signed: ZNH ([`@kingsznhone`](https://github.com/kingsznhone)) · [`@Crescent12138`](https://github.com/Crescent12138) · `gemini-4-neon` · 2026-12-10*
