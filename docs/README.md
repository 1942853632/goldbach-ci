# Goldbach CI v4 文档索引

本目录按主题拆分，方便不同角色的读者直接定位所需资料：

| 文档 | 领域 | 适合谁看 | 核心内容 |
| --- | --- | --- | --- |
| **[技术实战复盘报告](technical-report.md)** | 实战复盘 & 基准数据 | 好奇围观者、研究者、社区贡献者 | 为什么干掉 Jenkins+Docker、256G 单机变 1 TiB zram 气囊实测、79.2 GiB 大证明战绩、AIMD 退避、跨云支援与超售扩容复盘（[Discussion #9296](https://github.com/CGandGameEngineLearner/goldbach-proofs/discussions/9296)） |
| **[系统架构设计](architecture.md)** | 系统架构 | CI 开发者、系统工程师、架构师 | Master/Worker 解耦、7 端点通信协议、五段独立超时、内容寻址两级缓存、`systemd-run` + `cgroup v2` + `zram` 沙箱、Commit Pinning 与本地漂移自动滚动升级 |
| **[对外接口与技术规范](web-api-spec.md)** | 接口与协议规范 | `goldbach-web` 前后端、CLI / 监控接入方 | `/ci/v4/*` REST API、Policy v4 静态预检红线（128 文件 / 16 MiB / 1,024 闭包）、`compile_profile`、`check_statement`、`status × phase` 状态机、HMAC-SHA256 Webhook 与错误码表 |
| **[生产部署与运维手册](deployment.md)** | 部署与弹性运维 | 运维工程师、外部算力支援方 | 宿主机初始化、`zram` 与 `goldbach-ci-workers.slice` 配置、systemd 服务模板、5 分钟免密钥接入外部临时 Worker、零中断升级与排障 |

> 仓内 AI Agent 与贡献者开发规范另见根目录 **[`../AGENTS.md`](../AGENTS.md)**。
