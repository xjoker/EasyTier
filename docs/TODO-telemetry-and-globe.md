# TODO: 遥测日志收集与 Cloudflare Worker 3D 地球只读中控台

> **状态**：已定型，暂缓实现。当前优先把 EasyTier 核心基座打磨稳定、消除上游缺陷并保持对上游更新的低冲突跟进；待核心基座实网稳定后再按本设计推进。

## 1. 上报模型：默认关闭，仅海外汇聚节点启用

- 所有节点默认零公网上报。
- 仅在指定的 2–3 台海外节点上配置 `[telemetry.reporter]`（CF Worker URL、mode `0600` 上报 Token、mode `0600` E2EE 密钥）。
- 海外汇聚节点通过 EasyTier 内网自动采集全网可见节点（含国内、OpenWrt、IX）的 `link-stats`、`link-events`、OSPF 路由表、代理池状态、版本与 PQC 状态，打包加密后推送到 CF Worker。
- 多台海外汇聚器互相冗余，Worker 侧按 `(seq, ts)` 去重合并，挂掉任意单台不缺数据，国内节点零公网依赖。

## 2. 日志三档开关与四类高价值结构化数据

### 开关模式（`telemetry_mode`）
- `off`：热路径零内存分配、零磁盘 IO、零上报（长期稳定期默认）。
- `events`：前期试跑默认档，仅记录高价值结构化事件与 5 分钟聚合摘要。
- `debug`：单机排障临时档，增加 10 秒细粒度采样与异常前 30 秒黑匣子快照。

### 四类结构化记录（固定 `schema_v = 1`）
1. `path_switch`：切路前后旧路/新路、完整打分拆解（`rtt_p50/p95`、`jitter`、`loss`、`est_bw_mbps`、`transfer_cost`）、触发原因，以及**切路后 10 秒实际吞吐与重传率后验结果**（用于 AI 识别误切与调优权重）。
2. `proxy_event`：SS / SS-2022 / SOCKS5 / VLESS 建连耗时、测速排名变化、黑洞超时与切备用耗时、反向隧道重连次数（仅记录配置名，严禁包含密码/UUID/私钥/真实公网 IP）。
3. `link_summary`：每个活跃邻居每 5 分钟聚合一条（延迟分位数、丢包、重传率、`TCP_INFO` 峰值速率、主动探测消耗、是否命中 PQC、OSPF 通告次数）。
4. `anomaly_snapshot`：仅在断流 > 5s、吞吐骤降 > 70% 或 PQC 握手被拒时触发，转储前 30 秒内存环形缓冲。

### 性能与容量约束（200+ 节点）
- 热路径仅用非阻塞有界 `try_send`，队列满直接丢弃并累加 `dropped_events`，绝不阻塞业务转发。
- OpenWrt 节点默认仅用 1–2 MB 内存环缓冲，不写本地 Flash。
- 200 节点全网每天约 `100 MB` 未压缩 JSON，`zstd` 压缩后仅约 `18 MB/天`（`~540 MB/月`，CF R2 免费 10 GB 可存 18 个月），分摊带宽 `< 0.5 KB/s`。

## 3. Cloudflare Worker 3D 地球只读面板（零信任安全）

- **部署位置**：独立子目录 `easytier-contrib/easytier-globe-cf/`，不侵入 Rust 主二进制体积。
- **访问控制**：Cloudflare Access（Passkey / GitHub / 邮箱验证码）拦截第一道门，严格只读无控制下发接口。
- **端到端加密（E2EE）**：节点端使用 `AES-256-GCM`（12B 随机 nonce，匹配浏览器原生 `crypto.subtle`）加密载荷；Worker / Durable Object / R2 只存密文，不持密钥；浏览器本地解密渲染。
- **核心功能**：
  1. 3D 地球实时节点与多跳飞线（`cn -> tencent -> ix-jp -> us` / `cn -> hk-vless -> us`），点击节点查看所有邻居与链路详情。
  2. 云端失联/切路/代理全红告警（CF Worker Cron 仅读取非敏感存活计数，推送 Telegram / 飞书 / Bark）。
  3. 24 小时跨国链路时间轴回放与溯源（Durable Object 内存滚动 24h 密文快照）。
  4. 全网抗量子（ML-KEM-768）与节点版本覆盖率体检视图。
  5. **一键导出 AI 诊断包**：浏览器本地解密 R2 归档 + 24h 快照，输出脱敏 JSON（慢链路 Top-10、误切/高频抖动 Top-10、代理黑洞统计）直接交给 AI 复盘迭代。
- **明确不做**：不在 EasyTier 内建宿主机月流量配额熔断（宿主机含非 EasyTier 流量，由外部 `vnstat` 脚本配合 `disable_relay_data = true` 联动更准确）。
