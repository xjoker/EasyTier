# EasyTier `cat_proxy`：真 L3 国内外自动分流架构设计（替代 Clash）

> 本文档面向 EasyTier 的 **`cat_proxy`**（「真 L3 国内外自动分流与代理」模块，配置段 `[cat_proxy]`，默认关闭）提供完整架构与工程实现方案，覆盖出口节点声明、客户端可选分流数据面、Clash 兼容规则引擎与热更新、以及低冲突上游同步接缝与分阶段验证计划。
>
> 本文档中的所有 IP 地址与域名均采用 RFC 5737 / RFC 6598 / RFC 2606 文档保留网段与示例域名（如 `198.51.100.0/24`、`203.0.113.0/24`、`10.126.126.0/24`、`example.com`）。

---

## 1. 背景与设计目标

### 1.1 为什么在 EasyTier 中做真 L3 分流

传统代理客户端（如 Clash / Mihomo）在透明代理场景下通常采用「全流量进 TUN + Fake-IP + 用户态 L4 协议栈重组（gVisor/smoltcp）」方案。该模式在日常使用中存在四个典型痛点：

1. **国内流量也要过 TUN 与用户态拷贝**：即使规则命中 `DIRECT`，数据包仍需进出 TUN 并在用户态重组 TCP/UDP，带来额外 CPU、内存与延迟开销，在 OpenWrt 等低算力路由器上尤为明显。
2. **Fake-IP 的副作用**：Fake-IP（如 `198.18.0.0/15`）会破坏真实 IP 语义，导致 `ping`/ICMP、`traceroute`、直连 P2P、固定 IP 证书校验、重启后 DNS 缓存失效以及旁路由/容器网关下的转发异常。
3. **双层叠隧道**：如果用户已经部署了 EasyTier 组网，再叠加 Clash 做分流，会产生双 TUN 冲突、路由表打架、DNS 劫持链路复杂等问题。
4. **全协议支持不完整**：传统代理协议对全锥形 UDP（游戏、VoIP、WebRTC）、ICMP、QUIC（HTTP/3）的支持往往受限于服务端实现。

### 1.2 核心设计目标

| 目标 | 设计原则 |
| --- | --- |
| **默认关闭、零侵入** | 仅当客户端显式配置 `[cat_proxy] enabled = true`（或环境变量 `ET_CAT_PROXY_ENABLED=true`）时启用；关闭时数据面与内存开销均为零，与上游行为完全一致。 |
| **国内直连零损耗** | 国内直连流量不进 EasyTier TUN，直接走宿主物理默认网关（零额外拷贝、线速转发）。 |
| **无 Fake-IP 真 L3 出口** | 通过防污染分流 DNS 获取真实 IP，结合动态路由表将海外流量以原生 IP 包形式直发 EasyTier Exit Node，天然支持 TCP / 全锥形 UDP / ICMP / QUIC 全协议。 |
| **单 TUN 融合第三方机场池** | 同一张 TUN 下，既可走自家 EasyTier Exit Node（真 L3），也可对指定规则组走第三方 SS / SS-2022 / SOCKS5 / VLESS(+REALITY/Vision) 节点池（复用 `smoltcp` + `easytier-proxy`）。 |
| **Clash 规则严格兼容** | 严格 First-Match-Wins 顺序求值，精确实现 `no-resolve` 语义，支持 GEOIP / GEOSITE / RULE-SET 防墙热更新与零断流替换。 |
| **低冲突上游接缝** | 新增独立模块；Proto3 字段号 `>= 100`；`PacketType` 保持 `< 64`（兼容 UDP FEC 高两位保留约定）。 |

### 1.3 已拍板架构决策（ADR 摘要）

以下 3 项关键架构决策已正式定稿，作为 Phase A/B/C 实现的约束基线：

| 决策项 | 定稿方案 |
| --- | --- |
| **ADR-1：共 IP CDN 冲突兜底** | 95%+ 非冲突海外流量保持纯 L3 直发 Exit Node；仅对 `IpDecisionCache` 标记冲突的共 IP 流量的 TCP/443（及可选 80）启用客户端 `smoltcp` SNI 嗅探，重判命中 `ExitGroup` 时经出口侧轻量 Exit TCP 中继转发，命中 `DIRECT` 走受保护直连，命中 `ProxyPool` 走 `easytier-proxy`。 |
| **ADR-2：第三方代理池 UDP / QUIC** | Phase A/B 中，当策略组命中第三方代理池收到 UDP 流量时：若同策略组存在健康自家 Exit Node，自动将 UDP 分流给该 Exit Node（真 L3 全锥形）；否则拒绝 UDP/443（回发 ICMP Port Unreachable）促使浏览器毫秒级平滑回退 TCP/443；`easytier-proxy` 原生 UDP 关联（SOCKS5/SS-2022/VLESS UDP）留至 Phase C。 |
| **ADR-3：OpenWrt / Linux 路由接管** | 统一采用「内置分流 DNS（可作 `dnsmasq` 上游 `:5353`）+ 独立策略路由表 `table 100` + `SO_MARK` 排除 + 动态 `/32` 路由」，不接管 `main` 表 `0.0.0.0/0`，**不做 `nftables tproxy` 透明劫持**。 |

### 1.4 总体架构总览

```mermaid
flowchart TB
    subgraph Client["Opt-in Split-Route Client (单 TUN)"]
        App["本机/局域网应用"]
        OSRoute["OS 路由表 + 策略路由<br/>(国内/LAN/Underlay 直走物理口;<br/>海外真实 IP / 冲突 CDN IP 进 TUN)"]
        SplitDNS["防污染分流 DNS<br/>(接管 MagicDNS / 本地 :53)"]
        RuleEng["规则引擎 (ArcSwap 无锁)<br/>First-Match-Wins + no-resolve"]
        IpCache["IpDecisionCache<br/>(IP -> PolicyGroup / Conflict / TTL)"]
        TunFilter["CatProxyNicFilter<br/>(注册于 PeerManager NIC Pipeline)"]
        L3Exit["真 L3 出口分发<br/>ExitFlowBindings + 防串区降级链"]
        L4Term["轻量 L4 终结器 (smoltcp)<br/>仅用于第三方代理 & 冲突 IP SNI 嗅探"]
        ProxyPool["easytier-proxy 机场池<br/>(SS/SS-2022/SOCKS5/VLESS+REALITY)"]
        DirectDial["受保护直连 Socket<br/>(SO_MARK / protect_native_socket)"]
    end

    subgraph Mesh["EasyTier Mesh Overlay (加密隧道)"]
        ExitUS["Exit Node [tags: us-ai]<br/>disable_relay_data=true 可正交"]
        ExitJP["Exit Node [tags: jp-media]<br/>OSPF + link-monitor 上报质量"]
        ExitDNS["远端无污染 DNS 服务<br/>(ExitDnsRpc / 虚网 IP:53)"]
    end

    App -- "DNS 查询" --> SplitDNS
    SplitDNS <--> RuleEng
    SplitDNS -- "国内域名" --> DirectDial
    SplitDNS -- "海外域名" --> ExitDNS
    SplitDNS -- "写入真实 IP 决策 & OS /32 路由" --> IpCache
    IpCache -. "同步路由" .-> OSRoute

    App -- "国内 IP 包 (零损耗)" --> OSRoute
    OSRoute -- "物理口直出 (不进 TUN)" --> DirectDial
    OSRoute -- "海外/冲突 IP 包进 TUN" --> TunFilter
    TunFilter <--> IpCache
    TunFilter <--> RuleEng

    TunFilter -- "EasyTier 出口组 (真 L3)" --> L3Exit
    L3Exit -- "TCP/FullCone UDP/ICMP/QUIC" --> ExitUS
    L3Exit -- "防串区同组降级" --> ExitJP

    TunFilter -- "第三方机场组 或 冲突 CDN TCP/443" --> L4Term
    L4Term -- "SNI 重判 DIRECT" --> DirectDial
    L4Term -- "SNI 重判 ExitGroup" --> L3Exit
    L4Term -- "ProxyGroup" --> ProxyPool
```

---

## 2. 可作为代理出口的机器（Exit / Gateway Provider）

### 2.1 出口角色与标签声明

现有 EasyTier 仅通过 `flags.enable_exit_node = true` 声明一个无标签的全局出口节点，客户端在 `exit_nodes = ["10.126.126.1"]` 中按静态 IP 列表指定出口，无法表达「美区 AI」「日本流媒体」「香港 IX」等业务维度，也无法做到自动发现与按标签分组选路。

本设计在节点配置中新增可选 `[exit_provider]` 段（默认 `enabled = false`），与旧版 `flags.enable_exit_node` 向下兼容（当旧版 `enable_exit_node = true` 且未配置 `[exit_provider]` 时，自动等价于暴露默认标签 `["default"]`）：

```toml
[flags]
enable_exit_node = true
# 与出口角色完全正交：允许只做指定组出口，不替 mesh 内其他节点中继转发
disable_relay_data = true

[exit_provider]
enabled = true
# 规范化规则同 NodeZone：trim + lowercase，仅允许 [a-z0-9-_]，最多 16 个标签
tags = ["us-ai", "us-general"]
# 出口优先级权重（越小越优先，默认 100；用于同成本下的偏好或主备区分）
priority = 100
# 允许使用本出口的 ACL 组白名单；为空表示允许所有通过网络认证的节点
allowed_groups = ["family", "infra"]
# 出口侧远端无污染 DNS 服务（供客户端经加密隧道查询）
dns_service = true
# 出口侧用于解析海外域名的上游 DNS（仅在本出口节点本地物理口发出）
dns_upstreams = ["udp://1.1.1.1:53", "udp://8.8.8.8:53"]
# 出口公网健康探测（检测本机 WAN 是否断网/被封，防止成为黑洞）
health_probe_interval_secs = 30
health_probe_targets = ["https://www.gstatic.com/generate_204"]
```

### 2.2 与 `disable_relay_data` 的正交性设计

在真实部署中，海外高质量落地机（如住宅 IP、美区 AI 节点、流媒体解锁机）往往带宽昂贵或流量计费，管理员希望它**只充当指定规则组的互联网出口，而不充当 EasyTier mesh 内部节点之间的中继跳板（Relay）**。

在现有代码（`easytier-core/src/peers/context.rs` 与 `easytier-core/src/peers/route/peer_ospf_route.rs`）中：
- `flags.disable_relay_data = true` 会设置 `PeerFeatureFlag.avoid_relay_data = true`，使 OSPF 路由计算避免将该节点选作其他两个 Peer 之间的中间跳（Transit Relay），同时在转发平面拒绝非本节点终结的中继包。
- 而客户端发往出口节点的数据包，在 `PeerOutboundPacketRouter::send_msg_by_ip`（`easytier-core/src/peers/peer_manager.rs`）中：
  - `hdr.to_peer_id` 是该出口节点自身（`dst_peer_id == exit_peer_id`）；
  - `hdr.set_exit_node(true)` 标记该包由目标节点的 Exit NAT 引擎（`tcp_proxy_engine` / `udp_proxy_engine` / `icmp_proxy_engine`）终结并 NAT 出公网。

因此两者在数据面天然正交，只需在两处明确约束：
1. **转发平面**：`disable_relay_data` 仅约束「`hdr.to_peer_id != self.my_peer_id` 的中继转发」，绝不拦截「`hdr.to_peer_id == self.my_peer_id && hdr.is_exit_node()`」的出口终结流量。
2. **授权隔离**：出口节点收到 `is_exit_node == true` 的包时，在 `ProxyAcl` 中校验 `src_peer_id` 所属的 `PeerGroupInfo`（已有 ACL 组机制）是否满足 `exit_provider.allowed_groups`；未授权节点即使伪造 `is_exit_node` 标志也会被直接丢弃。
3. **跨区硬门禁协作（`NodeZone`）**：若该出口节点位于 `zone:us`，国内节点位于 `zone:cn`，两者间仍严格遵守 `ZonePolicy`（`easytier-core/src/peers/path/zone.rs`）：国内客户端不会直接与 `us` 出口节点打洞直连，而是经由 `border-hk` / `ix-*` 边界节点或 `[[zone_proxy]]` 隧道多跳到达 `exit-us`，既不触发跨区直连，又无需 `exit-us` 替任何其他节点做中继。

### 2.3 远端无污染 DNS 解析服务

为彻底避免国内 UDP/53 投毒且不引入 Fake-IP，出口节点需提供**经 EasyTier 加密隧道承载的远端 DNS 解析能力**。提供两种互补通道（优先 RPC）：

1. **方案一（主推）：`ExitDnsRpc`（复用现有 `PeerRpc` 框架）**
   - 在 `easytier-proto/proto/` 新增独立 `cat_proxy.proto`，定义 `ExitDnsRpc::Resolve(ExitDnsRequest) -> ExitDnsResponse`，承载原始 DNS wire query/response、可选 EDNS Client Subnet（默认剥离客户端真实 IP 防隐私泄露，可配置使用出口节点所属地区子网以优化海外 CDN 调度）。
   - **优势**：
     - 复用现有 `PacketType::RpcReq` / `PacketType::RpcResp`，**不新增 `PacketType`**（严格满足 `< 64`）；
     - 复用 EasyTier 加密与多跳路由，出口节点无需额外监听公网或物理口端口；
     - 天然支持请求超时、重试、并发限流，且可附带出口节点侧观测到的 `resolved_ttl` 与 `exit_tags` 元信息。
2. **方案二（兼容）：出口虚网 IP:53 UDP/TCP**
   - 出口节点若启用 `dns_service = true`，同时在其 EasyTier 虚拟 IP 的 `53/udp` 提供标准 DNS 转发，方便标准工具（`dig @10.126.126.10 example.com`）直接排障。

### 2.4 通过 OSPF 与 `link-monitor` 暴露质量与健康度

出口节点需将其「身份标签 + 健康状态 + 链路质量」暴露给客户端，使客户端能全自动选路与秒级故障降级：

1. **OSPF `RoutePeerInfo` 扩展（Proto3 字段号 `>= 100`）**：
   现有 `easytier-proto/proto/peer_rpc.proto` 中 `RoutePeerInfo` 已使用 `101 = node_zone`、`102 = no_border_p2p`。本设计顺延使用高字段号（上游 stock 节点自动忽略未知字段）：
   ```protobuf
   message ExitProviderAdvertisement {
     repeated string tags = 1;           // e.g. ["us-ai", "us-general"]
     uint32 priority = 2;                // 默认 100，越小越优先
     bool healthy = 3;                   // 出口自身公网健康探针结果
     bool dns_service = 4;               // 是否提供 ExitDnsRpc
     uint32 wan_latency_ms = 5;          // 出口自身到公网探针目标的 EWMA RTT (ms)
     uint32 load_percent = 6;            // 可选负载指标 (0-100)
     bool supports_ipv6_egress = 7;      // 出口是否具备公网 IPv6 出口能力
   }

   // 在 RoutePeerInfo 中新增：
   optional ExitProviderAdvertisement exit_provider = 103;
   ```
2. **复用 `link-monitor` 与 `EffectiveCost` 综合评分**：
   - 客户端到出口节点 `P` 的网内路径质量由现有 `PathQualityRegistry`（`easytier-core/src/peers/path/mod.rs`）与 `EffectiveCost`（`easytier-core/src/peers/path/cost.rs`）提供：
     - 直连出口节点时：直接读取 `PathQualityRegistry::global().evaluate_link(my_peer_id, P)`，包含 `rtt_p50`、尾部抖动 `2*(p95-p50)`、非线性丢包惩罚 `loss_penalty`、拥塞/CAR 限速惩罚 `congestion_penalty`、带宽序列化惩罚 `capacity_penalty` 以及 `PathFsm` 状态（`Failed`/`Locked` 施加 `LOCKED_PATH_COST_PENALTY = 100_000.0`）。
     - 多跳经由边界网关到达出口节点时：读取 OSPF 路由表累加的 `path_latency_latency_first`（其边权已由 `link-monitor` 经 `AdvertDamper` 阻尼后注入 OSPF）。
   - **客户端综合出口得分**：
     ```text
     ExitScore(P) =
         MeshEffectiveCost(self -> P)          // 来自 link-monitor / OSPF
       + exit_provider.wan_latency_ms * 0.5    // 出口侧自身到公网的 RTT
       + priority_bias(exit_provider.priority) // (priority - 100) * 5.0
       + unhealthy_penalty(!healthy)           // +100_000.0 (等效 unusable)
     ```
   - **阻尼防抖与快速撤回**：出口侧健康探针连续失败 N 次（默认 3 次）立即将 `healthy = false` 并触发一次 OSPF 版本更新（类似 `AdvertDamper` 的 expedite 机制）；恢复健康需连续成功 2 次且满足最小通告间隔，防止抖动切流。

---

## 3. 开启自动分流代理的客户端（Opt-in Split-Route Client）

### 3.1 显式开启与零侵入边界

- 配置入口：`[cat_proxy] enabled = true`（默认 `false`），并支持与 `[link_monitor]` 同风格的环境变量覆盖（`ET_CAT_PROXY_*`，如 `ET_CAT_PROXY_ENABLED`、`ET_CAT_PROXY_IPV6_MODE`、`ET_CAT_PROXY_ROUTING_TABLE_ID`、`ET_CAT_PROXY_CACHE_DIR`）。
- 当 `enabled = false` 时：
  - 不注册 `CatProxyNicFilter`；
  - 不启动分流 DNS 接管、不创建动态路由表、不加载 GEOIP/GEOSITE 文件；
  - `PeerOutboundPacketRouter` 完全沿用现有逻辑（静态 `exit_nodes` 与虚拟网路由）。

### 3.2 单 TUN 融合三种转发路径

客户端仍然只维护 **唯一一张 EasyTier TUN 网卡**（复用现有 `VirtualNic` / `SharedVirtualNic`），避免与系统其他 VPN 冲突。三种流量在同一架构下各行其道：

#### 路径 1：国内直连零损耗（`DIRECT`）
- **机制**：不向 OS 安装 `0.0.0.0/0` 指向 EasyTier TUN 的默认路由！OS 默认路由始终保持指向宿主物理网关（如 `eth0`/`en0`/`pppoe-wan`）。
- **哪些流量天然直连**：
  - 所有未写入动态路由表的国内公网 IP（`geoip:cn` 命中的域名解析后**不写 TUN 路由**）；
  - 私网地址（RFC1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、CGNAT `100.64.0.0/10` 除 EasyTier 自身网段外、链路本地 `169.254.0.0/16`、组播/广播）；
  - EasyTier 自身 underlay peer 地址与第三方机场服务器地址。
- **效果**：国内下载、视频、游戏、局域网互访完全不经过 TUN，零内核态-用户态拷贝，延迟与吞吐与未开 EasyTier 完全一致。

#### 路径 2：真 L3 走自家 EasyTier Exit Node（`ExitGroup`）
- **机制**：
  1. 命中海外/指定出口组的真实 IP 被动态写入 OS 路由表（`/32` 或静态代理大网段 CIDR 指向 EasyTier TUN）。
  2. IP 包进入 TUN 后，由 `PeerOutboundPacketRouter::send_msg_by_ip` 执行分流路由决策（在 `try_compress_and_encrypt` 之前，保留完整的加密、压缩与 `hdr.set_exit_node(true)` 标记）：
     - 查找 `IpDecisionCache`（或静态 IP 规则引擎）得到目标 `PolicyTarget::ExitGroup(group_name)`；
     - 从当前 OSPF 路由表筛选携带对应 `tag` 的健康出口候选集 `Vec<ExitCandidate>`；
     - 调用按组隔离的 `ExitFlowBindings`（复用并泛化 `easytier-core/src/peers/peer_manager.rs` 现有 `ExitFlowBindings`，4096 桶、5 元组 `FlowKey`、120s 空闲超时）保证同一 TCP/UDP/QUIC 流始终粘性落在同一出口节点，**绝不中途漂移导致连接断开或风控**。
  3. **协议完整性**：数据包以原生 L3 IP 包直达出口节点，经出口节点的 `TcpProxyEngine`、`UdpProxyEngine`（全锥形 NAT）、`IcmpProxyEngine` 转发到公网——**客户端零 L4 终结，天然支持 TCP、全锥形 UDP、QUIC/HTTP3、ICMP Ping/Traceroute**。
- **防串区有序降级链（Anti-Zone-Leak Ordered Fallback Chain）**：
  - 每个策略组显式定义有序候选层（tiers）与终止策略，绝不跨区乱降级：
    ```toml
    [[cat_proxy.group]]
    name = "us-ai"
    # 严格按顺序尝试：先从所有 tag="us-ai" 的健康 Exit Node 中按 ExitScore 择优；
    # 若全部不可用，降级到 tag="us-backup"；
    # 若仍不可用，降级到指定的第三方美国机场组；
    # 最终若全挂，执行 fail_action = "reject"（绝不悄悄走 hk-ix 或 cn DIRECT 导致账号封禁！）
    tiers = [
      { kind = "exit_tag", tag = "us-ai", strategy = "best_score" },
      { kind = "exit_tag", tag = "us-backup", strategy = "best_score" },
      { kind = "proxy_pool", profiles = ["airport-us-1", "airport-us-2"], strategy = "url_test" },
    ]
    fail_action = "reject" # 可选: "reject" (ICMP unreachable / TCP RST) | "direct"
    ```
  - 只有当前 tier 内**所有候选均处于 `unusable` / `!healthy` / 熔断冷却中**时，才按顺序进入下一个 tier；一旦高优先级 tier 恢复健康，**新流**自动切回高优先级 tier，**已有活跃流**继续靠 `ExitFlowBindings` 保持粘性直至自然结束（不杀活流）。

#### 路径 3：兼容第三方 SS / SS-2022 / SOCKS5 / VLESS(+REALITY/Vision) 机场池（`ProxyPool`）
- **现状对齐**：仓库已有 `easytier-proxy` crate（支持 `socks5h`、`http_connect`、`ss_aead`、`ss2022`、`vless` + TLS/WS/REALITY/Vision）以及 `easytier/src/tunnel/proxy_connector.rs` 中的 `EasyTierBaseDialer`（已内置 `socket_mark`、`bind_device`、`need_protect = true` 防环路能力）和 `[[proxy_profile]]` / `[[zone_proxy]]` 的 `url-test` 探活机制。
- **数据面衔接**：
  - 第三方代理协议工作在 L4/L5（TCP 流 / UDP 关联），无法直接转发裸 IP 包。
  - 当 `CatProxyNicFilter` 判定某包的目标策略为 `ProxyPool` 时，**消费该 `ZCPacket`（返回 `None` 阻止继续走 Peer 路由）**，将其注入客户端本地专属的 `CatProxySmoltcpTerminator`（复用 `easytier-core/src/gateway/smoltcp/` 的 `ChannelDevice` + `Net`，开启 IP 任意目标接收/虚拟监听，与现有 `SmoltcpPlane` 共享底层实现但不复用其 peer 桥接）。
  - `CatProxySmoltcpTerminator` 终结 TCP 三次握手后，携带目标 `(domain_or_ip, dst_port)`（优先携带 `IpDecisionCache` 或 SNI 恢复出的原始域名，构成 `ProxyTarget::Domain(host, port)` 以实现远端解析），通过 `ProxyPoolSelector`（复用 `url-test` EWMA RTT + 30s 冷却退避）选出最佳 `[[proxy_profile]]`，经 `EasyTierBaseDialer` 拨号并双向转发，回包再由 `CatProxySmoltcpTerminator` 注入 `PeerManager` 的 `replies: PacketRecvChan` 写回 TUN。
- **UDP / QUIC 处理（定稿策略与演进）**：
  - 当前 `easytier-proxy` 仅实现流式 `BoxStream`（TCP）。因此在 **Phase A/B** 采用明确的自动分流策略（默认 `udp_over_proxy_action = "prefer_exit_else_reject_quic"`）：
    - 若当前策略组中存在健康的自家 EasyTier Exit Node，自动将 UDP/QUIC 流量分流给该 Exit Node（享受真 L3 全锥形 UDP）；
    - 若当前策略组仅配置了第三方机场池（或组内 Exit Node 均不可用），对 UDP/443（QUIC）回发 ICMP Port Unreachable，促使现代浏览器在几十毫秒内平滑回退至 HTTP/2 over TCP/443，无感知通过第三方机场。
  - 在 **Phase C**：为 `easytier-proxy` 补齐 `UdpProxyConnector`（SOCKS5 UDP ASSOCIATE、SS-2022 UDP、VLESS UDP），实现第三方机场的完整 UDP 转发。

---

### 3.3 核心状态机：防污染分流 DNS（无 Fake-IP）+ 真实 IP 动态路由表 + 共享 CDN SNI 嗅探兜底

这是整个客户端分流架构最关键的部分。以下给出精确状态机与所有边界条件处理。

#### 3.3.1 DNS 请求处理状态机

客户端的本地分流 DNS 监听在现有 MagicDNS 虚网 IP（如 `100.100.100.101:53`，通过 `MagicDnsPacketFilter` 拦截）或本机 `127.0.0.1:53` / OpenWrt LAN `:5353`（对接 `dnsmasq`）。

```mermaid
stateDiagram-v2
    [*] --> RecvQuery: 收到 DNS Query (qname, qtype)
    RecvQuery --> MagicLocal: 匹配 EasyTier 内部域 (*.et.net / 静态区)
    MagicLocal --> [*]: 返回 MagicDNS 本地记录

    RecvQuery --> EvalRule: 外部域名 -> 规则引擎 (DNS 阶段)
    EvalRule --> DirectDNS: 命中 DIRECT
    EvalRule --> RemoteDNS: 命中 ExitGroup / ProxyPool
    EvalRule --> RejectDNS: 命中 REJECT (返回 NXDOMAIN / 0.0.0.0)
    EvalRule --> LazyResolve: 遇到无 no-resolve 的 IP 规则

    LazyResolve --> DirectDNS: 先用国内可信 DNS (DoH/DoT/UDP) 预解析
    DirectDNS --> ReEvalIP: 若来自 LazyResolve -> 用真实 IP 继续求值剩余规则
    ReEvalIP --> ReturnDirect: 最终命中 DIRECT
    ReEvalIP --> RemoteDNS: 最终命中代理组 (丢弃国内结果, 防污染重查!)
    DirectDNS --> ReturnDirect: 直接命中 DIRECT

    ReturnDirect --> [*]: 返回真实 IP (不写 OS TUN 路由!)

    RemoteDNS --> QueryExit: 优先走目标 ExitGroup 的 ExitDnsRpc;\n若仅配置 ProxyPool 则经 ProxyPool 查 1.1.1.1/8.8.8.8 (TCP/DoH)
    QueryExit --> UpdateCache: 获得无污染真实 IP 列表 & TTL
    UpdateCache --> DetectConflict: 写入 IpDecisionCache
    DetectConflict --> InstallRoute: 安装/续期 OS /32 (或 /128) -> TUN 路由
    InstallRoute --> [*]: 返回真实 IP 给应用
```

**关键防污染细节**：
1. **永远不信任未加密国内 DNS 对海外域名的回答**：只要规则引擎在域名阶段已判定走代理组，绝不向国内 ISP DNS 发起查询，直接通过目标 Exit Node 的 `ExitDnsRpc`（或经 `ProxyPool` 的 TCP/DoH）解析；不仅防投毒，还能获得**离出口节点最近的海外 CDN 边缘 IP**（避免国内 EDNS 把海外域名调度到绕路节点）。
2. **国内预解析防泄露**：仅当规则列表中存在不带 `no-resolve` 的 IP 规则（如 `GEOIP,CN,DIRECT`）且域名未命中前面的规则时，才向国内可信 DNS（推荐 DoH/DoT 或配置的 `domestic_dns`）预解析。若预解析出的 IP 命中 `GEOIP,CN`，说明确实是国内站点，直接返回；若**未命中** `GEOIP,CN`（或疑似投毒 IP），立即丢弃预解析结果，转走远端无污染 DNS 重新解析，再将无污染真实 IP 写入动态路由表并返回给应用！
3. **路由安装先于 DNS 响应返回**：在将海外真实 IP 返回给应用程序**之前**，必须先完成 `IpDecisionCache` 写入与 OS `/32` 路由安装（同步 await，Linux Netlink / macOS Routing Socket / Windows IPHelper 通常 `< 0.5ms`）。这消除了「应用拿到 IP 立刻发 SYN，但路由还没装好导致首包漏走物理口」的经典竞态条件。

#### 3.3.2 Cloudflare / Anycast CDN 共 IP 冲突与 TCP/443 SNI 嗅探兜底

**问题场景**：在无 Fake-IP 架构下，多个域名可能共享同一个真实 IP（典型例子：Cloudflare Anycast IP `203.0.113.50` 同时承载了 `a.example.com` 走 `DIRECT`、`ai.example.org` 走 `us-ai`、`media.example.net` 走 `jp-media`）。单纯靠 L3 目标 IP 无法区分这三个域名的流。

**精确解决机制**：

1. **冲突检测（`IpDecisionCache`）**：
   每个 IP 条目维护：
   ```rust
   pub struct IpDecisionEntry {
       pub primary_group: PolicyTarget,
       /// 近期解析到该 IP 的域名 -> (PolicyTarget, expire_at)
       pub domains: SmallVec<[(LowerName, PolicyTarget, Instant); 4]>,
       /// 当 domains 中存在 >= 2 个不同 PolicyTarget，或 IP 命中配置的 shared_cdn_cidrs 时置 true
       pub conflicted: bool,
       pub route_installed: bool,
       pub dns_expire_at: Instant,
       pub last_flow_active_at: Instant,
   }
   ```
   - 只要某 IP 的 `conflicted == true`（即使其中一个是 `DIRECT`），**必须将该 IP 的 `/32` 路由装入 TUN**，确保所有发往该 IP 的流量先进入 `CatProxyNicFilter` 接受精细分流。

2. **TCP/443（及可选 TCP/80）SNI / Host 嗅探兜底**：
   - 当 `CatProxyNicFilter` 收到发往 `conflicted == true` IP 的 **TCP 目标端口 443（或 80）** 数据包时：
     - 将该连接导向 `CatProxySmoltcpTerminator`（而不是直接 L3 发给某个 Exit Node）；
     - `smoltcp` 完成本地三次握手后，使用 **Peek 缓冲区**读取首个应用层报文（超时 2s，上限 4 KiB），纯零拷贝解析 TLS `ClientHello` 中的 **SNI**（RFC 6066）或明文 HTTP 的 `Host` 头；
     - 用提取出的真实 `sni` 重新走规则引擎得到精确 `PolicyTarget`：
       - **`DIRECT`**：通过 `EasyTierBaseDialer`（带 `SO_MARK` / `protect_native_socket`，绕过 TUN）直连目标 IP:port，将 Peek 缓冲区中的完整 `ClientHello` 原样透传后进入双向 splice。
       - **`ProxyPool`**：通过 `easytier-proxy` 携带 `ProxyTarget::Domain(sni, port)` 拨号，透传 `ClientHello`。
       - **`ExitGroup(tag)`**：由于 TCP 握手已在客户端 `smoltcp` 终结，无法再发裸 SYN 包给 Exit Node；此时复用 Exit Node 上已有的轻量化流通道（**Exit TCP Relay** 或向 Exit Node 虚网 IP 发起的内部隧道流，经 `ExitTcpConnectRpc` / 复用 `TcpProxy` 流入口），透传 `ClientHello` 并由 Exit Node 发出公网连接。
       - **注意**：只有 `conflicted == true` 的极少数共 IP 流量才走这一步；**95%+ 非冲突海外流量完全不经过 `smoltcp`，保持零开销真 L3 直发 Exit Node！**

3. **冲突 IP 上的非 TLS / UDP / QUIC 兜底**：
   - 若冲突 IP 收到 UDP/443（QUIC）：
     - 若配置 `sniff_quic_reject_on_conflict = true`（默认开启）：回发 ICMP Port Unreachable，促使浏览器瞬间回退至 TCP/443，从而精确触发 SNI 嗅探，彻底杜绝 QUIC 串区；
     - 否则按 `conflict_fallback` 策略处理（默认取该 IP 最近一次 DNS 查询的 `PolicyTarget`，次选该组的 `default_proxy`）。

#### 3.3.3 边界情况处理

1. **DNS TTL 过期与活跃流保护（不杀长连接）**：
   - 实际 DNS TTL 可能很短（如 CDN 常见 30s–60s），而 SSH、WebSocket、大文件下载或游戏会话可持续数小时。
   - 回收条件采用**双条件守卫**：只有当 `now > entry.dns_expire_at + route_grace_period`（默认 `grace = 300s`）**且** `now > entry.last_flow_active_at + flow_idle_timeout`（默认 `180s`）时，后台 GC 任务才从 OS 路由表卸载该 `/32` 路由并移除缓存条目。
   - **路由表上限保护**：动态 `/32` 路由默认上限 `max_dynamic_routes = 4096`（OpenWrt 默认 `1024`），超限时按 LRU 优先淘汰无活跃流的条目；对规则中显式配置的静态代理大段 CIDR（如 `IP-CIDR,203.0.113.0/24,us-ai`），直接以聚合前缀安装路由，不拆分成 `/32`。

2. **IPv6 防泄露与双栈策略**：
   - 家庭宽带（尤其是国内光猫）普遍拥有原生公网 IPv6，若只代理了 IPv4 而放行了 `AAAA` 记录，浏览器 Happy Eyeballs 会直接走国内原生 IPv6 访问海外站点导致超时或泄露。
   - 提供三种可配置模式 `ipv6_mode`：
     - `"auto"`（默认）：查询目标 `ExitGroup` 是否具备 `supports_ipv6_egress == true`；若具备，放行 `AAAA` 并同步安装 IPv6 `/128` 动态路由进 TUN；若不具备（或走仅支持 IPv4 的机场），分流 DNS 对代理域名的 `AAAA` 查询直接返回空 `NOERROR`（NODATA），强制应用走 IPv4 代理，**国内域名 `AAAA` 仍完全正常直连**。
     - `"prefer_v4"`：所有代理域名一律屏蔽 `AAAA`，国内域名保留双栈。
     - `"dual_stack"`：始终放行并安装 IPv6 路由。

3. **跨平台路由环路防死锁（Linux / OpenWrt / macOS / Windows / Mobile）**：
   EasyTier 自身的 underlay 流量（连向 peer、border gateway、第三方机场服务器、国内上游 DNS）绝对不能再被路由进 EasyTier TUN，否则立刻产生路由环路死锁。分平台防护矩阵如下：

   | 平台 | 动态路由安装机制 | Underlay 防环路机制 | 关键注意事项 |
   | --- | --- | --- | --- |
   | **Linux / OpenWrt** | **独立路由表 + 策略路由**（`table 100` + `ip rule add not fwmark <mark> lookup 100 pref 1000` + 动态 `/32` 路由），绝不污染 `main` 表 `0.0.0.0/0`，**不做 `nftables tproxy`** | 复用现有 `flags.socket_mark`（`SO_MARK`）标记所有 EasyTier underlay socket、`EasyTierBaseDialer`、国内 DNS 与热更新 socket | 旁路由/LAN 场景直接以内置分流 DNS（`:5353`）对接 `dnsmasq` 上游；兼容 OpenWrt `fw4/nftables` 与 `mwan3`；退出时通过 RAII 守卫原子清理 `ip rule` 与 `table 100` |
   | **macOS** | `PF_ROUTE` / Routing Socket 安装动态 `/32` 路由指向 `utunX` | 1) 为已解析的 underlay peer / 机场 IP / 国内 DNS 自动维护 `host /32 -> 物理默认网关` 例外路由；2) Socket 绑定 `IP_BOUND_IF`（物理默认出口网卡） | 监听系统默认网关切换事件（Wi-Fi <-> 有线），自动刷新例外路由的下一跳 |
   | **Windows** | `CreateIpForwardEntry2` 安装动态 `/32` 路由指向 Wintun | 1) `IP_UNICAST_IF` 绑定物理出口网卡（复用现有 `NativeSocketProtector`）；2) 维护物理网关例外 `/32` 路由 | 路由表清理挂载控制台/服务退出钩子，防止异常退出残留路由 |
   | **Android / HarmonyOS** | `VpnService.Builder` 添加路由 | 严格复用 `docs/socket-protection.md` 中的 `need_protect = true` + `VpnConnection.protect(fd)` 异步 ACK 门禁 | 确保 `CatProxySmoltcpTerminator` 的直连/机场外呼 socket 与国内 DNS socket 全部携带 `need_protect = true` |

---

## 4. 规则引擎：兼容 Clash 写法、严格顺序求值与热更新

### 4.1 严格 First-Match-Wins 顺序求值模型

规则引擎严格遵守 **从上到下、先命中者胜出（First-Match-Wins）** 语义，与 Clash / Mihomo 用户心智完全一致。

#### 4.1.1 支持的规则类型与语法兼容矩阵

| 规则类型 | Clash 语法示例 | 匹配阶段 | 说明 |
| --- | --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.com,us-ai` | DNS / SNI | 精确匹配（大小写不敏感，自动规范化尾点） |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,jp-media` | DNS / SNI | 后缀匹配（标签边界对齐，`example.org` 匹配 `a.example.org` 但不匹配 `badexample.org`） |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,streaming,jp-media` | DNS / SNI | 子串匹配 |
| `GEOSITE` | `GEOSITE,cn,DIRECT` / `GEOSITE,openai,us-ai` | DNS / SNI | 展开为对应分类的域名集合（支持 `@attr` 属性过滤如 `GEOSITE,google@cn,DIRECT`） |
| `IP-CIDR` | `IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | DNS / L3 | IPv4 CIDR 前缀匹配 |
| `IP-CIDR6` | `IP-CIDR6,2001:db8::/32,us-ai,no-resolve` | DNS / L3 | IPv6 CIDR 前缀匹配 |
| `GEOIP` | `GEOIP,CN,DIRECT` / `GEOIP,PRIVATE,DIRECT,no-resolve` | DNS / L3 | 国家/地区代码匹配（支持 `PRIVATE` 内置私网段） |
| `DST-PORT` | `DST-PORT,53,DIRECT` / `DST-PORT,8000-8080,us-ai` | L3 / SNI | 目标端口或端口范围匹配（DNS 阶段不可用，自动跳过） |
| `NETWORK` | `NETWORK,udp,us-ai` | L3 | 传输层协议（`tcp`/`udp`/`icmp`），DNS 阶段跳过 |
| `RULE-SET` | `RULE-SET,cn-domains,DIRECT` | 取决于 behavior | 引用外部 `.list`（domain/ipcidr/classical）或 `.yaml`（`payload:`）规则集，按其所在位置参与顺序求值 |
| `MATCH` | `MATCH,us-general` | 全部阶段 | 兜底规则，必须位于末尾 |

#### 4.1.2 `no-resolve` 语义的精确处理

`no-resolve` 是 Clash 规则语义中最容易实现出错的细节，本设计按两个阶段精确定义：

1. **DNS 查询阶段（输入只有 `qname`，尚未解析出 IP）**：
   - 按规则索引 `0..N` 顺序推进：
     - 遇到**域名类规则**（`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `GEOSITE` / domain `RULE-SET`）：直接匹配 `qname`，命中则立即结束。
     - 遇到**带 `no-resolve` 的 IP 类规则**（`IP-CIDR,...,no-resolve`、`GEOIP,...,no-resolve`、ipcidr `RULE-SET` 标记 `no-resolve`）：**跳过（不触发预解析）**，继续向下匹配后续域名规则。
     - 遇到**不带 `no-resolve` 的 IP 类规则**（如 `GEOIP,CN,DIRECT`）：触发一次**受控预解析（Lazy Resolve）**，向国内可信 DNS 获取候选 IP（仅触发一次，后续 IP 规则复用该结果）；随后按规则顺序检查该 IP 是否命中：
       - 若命中 `DIRECT`（如 `GEOIP,CN,DIRECT`）：直接返回该国内真实 IP；
       - 若未命中，继续向后评估剩余规则；若最终命中某个代理组，则**丢弃国内预解析结果**，改走远端无污染 DNS 重新解析，防止污染结果混入路由表。
2. **L3 数据包阶段（输入为 `(src_ip, dst_ip, proto, dst_port)`，可能无前置 DNS）**：
   - 若 `IpDecisionCache` 中已存在该 `dst_ip` 的非冲突决策，直接复用缓存结果（`O(1)` 哈希查找）。
   - 若为裸 IP 访问（未经过 DNS，如 Telegram / 游戏服 / 硬编码 IP）：跳过所有域名类规则，严格按顺序评估 `IP-CIDR` / `IP-CIDR6` / `GEOIP` / `DST-PORT` / `NETWORK` / `MATCH`（此时所有 IP 规则无论是否标注 `no-resolve` 均生效）。

#### 4.1.3 保序高速编译数据结构（Priority-Indexed Compilation）

单纯线性扫描上万条规则会拖慢每包/每查询延迟；但若简单把所有规则扔进独立的哈希表/前缀树又会破坏 First-Match-Wins 顺序。本设计采用 **优先级索引编译（Priority-Indexed Compilation）**：

1. **规则编号与 Barrier 分段**：
   - 将配置中的每条规则赋予严格递增的 `rule_index: u32`。
   - 针对 DNS 阶段：将规则列表按**「不带 `no-resolve` 的 IP 规则」**切分为若干连续段（Segment）。大多数常见配置（如 `域名规则... -> IP-CIDR(no-resolve)... -> GEOIP,CN,DIRECT -> MATCH`）只会被切分为 **1~2 个 Segment**！
2. **段内多索引并查、取最小 `rule_index`**：
   - 每个 Segment 内，编译器将规则编译为：
     - `exact_domains: HashMap<Box<str>, (u32, Action)>`（仅保留最小 `rule_index`）；
     - `suffix_trie: ReverseLabelTrie<(u32, Action)>`（按域名标签倒序压缩前缀树，单次查找 `O(domain_len)`，沿途记录最小 `rule_index`）；
     - `keywords: Vec<(u32, Box<str>, Action)>`（通常极少，线性扫描并在超过当前最优 `rule_index` 时提前剪枝）；
     - `ipv4_trie` / `ipv6_trie`: 紧凑基数树（Radix Trie，每个前缀节点记录该前缀命中的最小 `rule_index`，查表时沿路径取所有祖先节点中最小的 `rule_index`）。
   - **求值时**：在当前 Segment 中分别查 `exact_domains`、`suffix_trie`、`keywords`，取三者中 `rule_index` 最小者即为该 Segment 的严格 First-Match-Wins 结果！只有当前 Segment 未命中时，才触发该段末尾的 IP Barrier 预解析并进入下一段。
   - **复杂度**：无论加载 10 万条 GEOSITE 还是 5 万条 IP-CIDR，单次查询耗时均稳定在 **微秒级（`< 5 μs`）**，且结果与逐条线性扫描 **100% 数学等价**。

---

### 4.2 GEOIP / GEOSITE / RULE-SET 动态热更新与 OpenWrt 资源控制

#### 4.2.1 防墙拉取、校验与原子落盘

国内节点直接拉取 GitHub / 规则集 URL 容易被墙或超时，因此更新器设计为：

1. **借道拉取（`update_via`）**：
   - 每个规则源（`geoip`、`geosite`、`[[cat_proxy.rule_set]]`）支持配置 `update_via = "us-general"`（指定某个 `ExitGroup` 或 `ProxyPool` 名称，默认 `"auto"` 即优先走任意健康代理组，失败再回退直连）。
   - HTTP 客户端底层直接复用 `EasyTierBaseDialer` / 出口隧道流，不依赖系统代理环境变量。
2. **安全校验**：
   - 支持 `ETag` / `If-Modified-Since` 增量检查，未变更时不下载、不写盘；
   - 下载完成后强制校验：文件体积上限（如单文件 `<= 16 MiB`）、可选 `sha256` / Ed25519 签名（复用 `easytier-core` 现有 `discovery` 签名校验逻辑）、以及完整语法试编译；**任何校验失败均中止更新并保留旧版本**。
3. **原子落盘**：
   - 写入同目录临时文件 `<name>.tmp.<pid>` -> `fsync()` -> `rename()` 原子替换目标文件，杜绝路由器意外断电导致的半截损坏文件。
   - 支持 `cache_dir = "/tmp/easytier-rules"`（OpenWrt 可设为内存盘 `/tmp` 避免频繁擦写 Flash，首次启动从 `/etc/easytier/rules` 读取预置基线）。

#### 4.2.2 `ArcSwap` 无锁热替换与零断流

- 编译完成的 `CompiledRuleSet` 存放在 `ArcSwap<CompiledRuleSet>`（与 `PeerManagerCore` 现有 `nic_packet_process_pipeline` 模式一致）。
- 热更新流程：
  1. 后台更新线程在独立任务中解析新规则集并构建全新的 `CompiledRuleSet`（此时线上流量仍无锁读取旧快照）；
  2. 新快照构建成功后，调用 `rule_engine.store(Arc::new(new_ruleset))` 单次原子指针交换；
  3. **零断流保证**：
     - 已建立的 TCP/UDP/QUIC 流受 `ExitFlowBindings` 与 `IpDecisionCache` 活跃流保护，**不会因为规则热更新被中途切断**；
     - 仅对新 DNS 查询与新流立即生效；旧 `CompiledRuleSet` 在所有正在执行的读临界区结束后由 `Arc` 自动释放。

#### 4.2.3 OpenWrt 内存与 Flash 预算控制

面向 128 MB / 256 MB RAM、16 MB–64 MB Flash 的常见 OpenWrt 路由器，制定明确硬预算：

| 资源项 | 预算目标 | 实现手段 |
| --- | --- | --- |
| **规则引擎常驻 RAM** | **≤ 8 MiB**（典型 CN+Proxy 规则集） | **按需裁剪加载（Lazy Trimming）**：解析 `geosite.dat` / `geoip.mmdb` 时，**仅加载当前配置 `rules` 实际引用的分类与国家码**（如仅加载 `cn`、`geolocation-!cn`、`openai`，丢弃其余数百个未使用分类），内存占用降低 80%+。 |
| **动态 IP 路由表 RAM** | **≤ 2 MiB** | `IpDecisionCache` 与 `ExitFlowBindings` 均有严格容量上限（OpenWrt profile 默认 `max_dynamic_routes = 1024`），使用紧凑定长结构与 `SmallVec`。 |
| **Flash 占用** | **≤ 3 MiB** | 支持轻量裁剪版 `.mmdb`/`.dat` 或 EasyTier 预编译压缩规则包（`.etgeo`，zstd 压缩）；热更新目录默认可指向 `/tmp`（tmpfs），仅在手动 `save` 或低频周期刷入 Flash。 |
| **编译峰值 RAM** | **≤ 16 MiB** | 流式解析 `.list`/`.yaml`/`.dat`，不在内存中同时保留整份未压缩原始文件与编译后 Trie；OpenWrt 模式下采用「先 drop 旧非活跃缓存再构建或增量编译」策略。 |

---

### 4.3 完整 TOML 配置示例

#### 示例 A：海外出口节点（只做美区 AI 出口，不当 mesh 中继）

```toml
hostname = "exit-us-west-1"
instance_name = "mesh-main"
ipv4 = "10.126.126.10/24"

[network_identity]
network_name = "my-mesh"
network_secret = "replace-with-strong-secret"

[[peer]]
uri = "tcp://198.51.100.10:11010" # border-hk 边界网关

[flags]
enable_exit_node = true
disable_relay_data = true          # 与出口正交：不替 mesh 内其他节点中继

[exit_provider]
enabled = true
tags = ["us-ai", "us-general"]
priority = 100
allowed_groups = ["home", "dev"]
dns_service = true
dns_upstreams = ["udp://1.1.1.1:53", "udp://8.8.8.8:53"]
health_probe_interval_secs = 30
health_probe_targets = ["https://www.gstatic.com/generate_204"]
```

#### 示例 B：国内客户端（显式开启单 TUN 真 L3 分流 + 第三方机场备用）

```toml
hostname = "router-home-cn"
instance_name = "mesh-main"
ipv4 = "10.126.126.2/24"

[network_identity]
network_name = "my-mesh"
network_secret = "replace-with-strong-secret"

[[peer]]
uri = "tcp://198.51.100.10:11010" # border-hk 边界网关

[flags]
accept_dns = true
socket_mark = 0x51a0               # Linux/OpenWrt 防路由环路 fwmark
latency_first = true

# 第三方机场节点定义（直接复用现有 [[proxy_profile]] 格式）
[[proxy_profile]]
name = "airport-us-1"
[[proxy_profile.hops]]
server = "203.0.113.20:443"
protocol = "vless"
uuid = "00000000-0000-4000-8000-000000000001"
flow = "xtls-rprx-vision"
[proxy_profile.hops.transport]
reality = true
sni = "www.example.com"
reality_public_key = "replace-with-reality-pbk"
reality_short_id = "01020304"

[[proxy_profile]]
name = "airport-jp-1"
[[proxy_profile.hops]]
server = "203.0.113.21:8388"
protocol = "ss2022"
cipher = "2022-blake3-aes-128-gcm"
psk = "replace-with-base64-psk"

# === 新增：显式开启 cat_proxy 真 L3 自动分流（默认关闭，支持 ET_CAT_PROXY_* 环境变量覆盖） ===
[cat_proxy]
enabled = true
ipv6_mode = "auto"                 # "auto" | "prefer_v4" | "dual_stack"
routing_table_id = 100             # Linux/OpenWrt 独立策略路由表号
max_dynamic_routes = 4096
route_grace_secs = 300
sniff_conflict_sni = true          # 共 IP CDN 自动触发 TCP/443 SNI 嗅探
sniff_quic_reject_on_conflict = true
shared_cdn_cidrs = [
  "198.51.100.128/25",             # 示例：可追加已知高冲突 CDN 网段
]

[cat_proxy.dns]
listen = ["127.0.0.1:5353"]        # 同时自动接管 MagicDNS 虚网 IP:53
domestic_upstreams = ["https://223.5.5.5/dns-query", "udp://223.5.5.5:53"]
fallback_remote_upstreams = ["https://1.1.1.1/dns-query"] # 仅无 ExitDnsRpc 时使用
cache_max_entries = 8192

[cat_proxy.geo]
geoip_path = "/etc/easytier/rules/geoip.mmdb"
geosite_path = "/etc/easytier/rules/geosite.dat"
cache_dir = "/tmp/easytier-rules"
auto_update = true
update_interval_hours = 24
update_via = "us-general"          # 借海外出口组拉取，防墙
geoip_url = "https://rules.example.com/geoip.mmdb"
geosite_url = "https://rules.example.com/geosite.dat"

# 策略组与防串区有序降级链
[[cat_proxy.group]]
name = "us-ai"
tiers = [
  { kind = "exit_tag", tag = "us-ai", strategy = "best_score" },
  { kind = "proxy_pool", profiles = ["airport-us-1"], strategy = "url_test" },
]
fail_action = "reject"             # 严格防串区：美区全挂时拒绝，不泄露到其他区或直连

[[cat_proxy.group]]
name = "jp-media"
tiers = [
  { kind = "exit_tag", tag = "jp-media", strategy = "best_score" },
  { kind = "proxy_pool", profiles = ["airport-jp-1"], strategy = "url_test" },
]
fail_action = "reject"

[[cat_proxy.group]]
name = "us-general"
tiers = [
  { kind = "exit_tag", tag = "us-general", strategy = "best_score" },
  { kind = "exit_tag", tag = "hk-ix", strategy = "best_score" },
  { kind = "proxy_pool", profiles = ["airport-us-1", "airport-jp-1"], strategy = "url_test" },
]
fail_action = "direct"

# 外部规则集（兼容 Clash .list / .yaml）
[[cat_proxy.rule_set]]
name = "ai-domains"
format = "yaml"                    # "list" | "yaml"
behavior = "domain"                # "domain" | "ipcidr" | "classical"
url = "https://rules.example.com/ai-domains.yaml"
interval_hours = 12
update_via = "us-general"

# 严格 First-Match-Wins 顺序规则（兼容 Clash 语法）
[cat_proxy.rules]
entries = [
  "GEOIP,PRIVATE,DIRECT,no-resolve",
  "DOMAIN-SUFFIX,cn,DIRECT",
  "RULE-SET,ai-domains,us-ai",
  "DOMAIN-SUFFIX,ai.example.org,us-ai",
  "DOMAIN-SUFFIX,media.example.net,jp-media",
  "GEOSITE,cn,DIRECT",
  "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
  "GEOIP,CN,DIRECT",
  "MATCH,us-general",
]
```

### 4.4 Clash 规则导入工具（`easytier-cli route import-clash`）

为降低现有 Clash/Mihomo 用户迁移成本，在 `easytier-cli` 中提供规则转换与诊断子命令：

```sh
# 1. 导入 Clash/Mihomo YAML 配置为 EasyTier cat_proxy TOML 片段
easytier-cli route import-clash \
  --input clash-config.yaml \
  --output cat-proxy.toml \
  --map-group "AI=us-ai" \
  --map-group "JP=jp-media" \
  --map-group "PROXY=us-general" \
  --dry-run

# 2. 运行时诊断：模拟某域名或 IP 会命中哪条规则、走哪个出口/机场
easytier-cli route explain api.example.com
easytier-cli route explain 203.0.113.50 --port 443 --proto tcp

# 3. 触发规则集立即热更新与查看动态路由/冲突表状态
easytier-cli route reload --fetch
easytier-cli route stats
```

**`import-clash` 转换行为规范**：
- 自动解析 Clash YAML 中的 `rules`、`rule-providers` 与 `proxy-groups` 名称映射；
- 保留原始规则顺序与 `,no-resolve` 修饰符；
- 对暂不支持的少数 Clash 专属规则（如 `PROCESS-NAME`、`AND`/`OR`/`NOT` 逻辑组合规则）：在 `--dry-run` 与输出报告中显式列出跳过行号与原因，绝不静默丢弃；
- 可选 `--import-proxies` 将 Clash `proxies:` 中的 `ss`、`ss2022`、`socks5`、`vless` 节点自动转换为 EasyTier `[[proxy_profile]]`（敏感字段提示检查权限）。

---

## 5. 低冲突上游同步接缝与分阶段实施计划

### 5.1 上游同步接缝设计（最小改动原则）

为保证后续持续 `git rebase` / 合并 EasyTier 上游更新时冲突最小化，所有核心实现均放在**全新独立模块**中，对现有上游文件仅做最小钩子接入：

#### 新增独立模块（零上游冲突）
- `easytier-proto/proto/cat_proxy.proto`：`ExitDnsRpc` 与管理诊断 RPC 定义。
- `easytier-core/src/cat_proxy/`：
  - `mod.rs` / `config.rs`：TOML 配置模型、环境变量（`ET_CAT_PROXY_*`）与校验（`CatProxyConfig`、`ExitProviderConfig`）；
  - `engine.rs` / `trie.rs`：First-Match-Wins 规则编译器（Segment + ReverseLabelTrie + RadixTrie + `ArcSwap`）；
  - `dns.rs`：防污染分流 DNS 调度器与 `ExitDnsRpc` 服务端/客户端；
  - `ip_table.rs`：`IpDecisionCache`（冲突检测、TTL/活跃流双守卫 GC）；
  - `exit_selector.rs`：按 `tags` 过滤 + `EffectiveCost` 评分 + 防串区有序降级链 + 分组 `ExitFlowBindings`；
  - `sni.rs`：零拷贝 TLS ClientHello SNI 与 HTTP Host 解析器；
  - `updater.rs`：防墙规则集拉取、校验、原子落盘与按需裁剪。
- `easytier/src/instance/cat_proxy/`：
  - `mod.rs`：组装 `CatProxyRuntime`（绑定 `PeerManagerCore`、`VirtualNic`、`EasyTierBaseDialer`）；
  - `os_route/`：分平台动态路由与防环路适配器（`linux.rs`、`darwin.rs`、`windows.rs`）；
  - `l4_terminator.rs`：复用 `gateway::smoltcp` 的轻量 TCP 终结器（服务于 `ProxyPool` 与冲突 IP SNI 嗅探）。

#### 对上游现有文件的最小改动点

| 现有文件 | 改动范围（预计行数） | 兼容性约束 |
| --- | --- | --- |
| `easytier-proto/proto/peer_rpc.proto` | 在 `RoutePeerInfo` 增加 `optional ExitProviderAdvertisement exit_provider = 103;`（~15 行） | 字段号 `>= 100`，上游节点自动忽略 |
| `easytier-core/src/config/toml.rs` | 在 `Config` 与 `ConfigLoader` 增加 `exit_provider: Option<ExitProviderConfig>` 与 `cat_proxy: Option<CatProxyConfig>`（~30 行） | 默认 `None`，向下 100% 兼容 |
| `easytier-core/src/peers/peer_manager.rs` | 1) 在 `PeerOutboundPacketRouter::send_msg_by_ip` 暴露可选 `CatProxyExitRouter` 钩子，位于 `run_nic_packet_process_pipeline` 之后、`try_compress_and_encrypt` 之前（~20 行）；2) 允许 `CatProxyNicFilter` 注册到现有 `nic_packet_process_pipeline` | 不修改 `PacketType`（保持 `< 64`）；未启用时走零开销分支 |
| `easytier-core/src/peers/route/peer_ospf_route.rs` | 透传本地 `ExitProviderAdvertisement` 到 `RoutePeerInfo` 并在 `list_route_infos` 中可见（~25 行） | 不改变现有 OSPF 拓扑算法与收敛逻辑 |
| `easytier-core/src/gateway/proxy/proxy_acl.rs` | 出口终结包增加 `exit_provider.allowed_groups` 检查（~15 行） | 仅在配置 `allowed_groups` 非空时生效 |
| `easytier/src/instance/composition.rs` | 当 `cat_proxy.enabled == true` 时拉起 `CatProxyRuntime`，当 `exit_provider.enabled == true` 时注册 `ExitDnsRpc`（~25 行） | 默认不执行 |
| `easytier/src/easytier-cli.rs` | 注册 `route import-clash` / `explain` / `reload` / `stats` 子命令（~20 行） | 纯增量 CLI |

---

### 5.2 分阶段实施顺序（Phase A / B / C）

#### Phase A：MVP — 真 L3 出口与核心分流闭环
1. **出口侧**：实现 `[exit_provider]` 配置、`RoutePeerInfo` field `103` 通告、`disable_relay_data` 正交性单测、`ExitDnsRpc` 服务端、公网健康探针。
2. **规则引擎**：实现严格 First-Match-Wins 编译器（`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `IP-CIDR` / `GEOIP` / `GEOSITE` / `MATCH` + `no-resolve` 精确语义）与单测。
3. **客户端数据面**：实现 `[cat_proxy]` 防污染分流 DNS、`IpDecisionCache`、Linux/OpenWrt 独立策略路由表（`table 100` + `SO_MARK`）、`PeerOutboundPacketRouter` 按组选路 + `ExitFlowBindings` + 防串区降级链。
4. **验收门槛**：国内流量不进 TUN；海外 TCP / 全锥形 UDP / QUIC / ICMP 经真 L3 走指定标签 Exit Node；出口断网 10s 内自动同组切换且不串区。

#### Phase B：替代 Clash 完整体验 — 机场池、SNI 嗅探、热更新与导入工具
1. **第三方机场池**：实现 `CatProxySmoltcpTerminator` + `easytier-proxy` 桥接、`url-test` 选优、UDP/443 QUIC 平滑降级。
2. **共 IP CDN 兜底**：实现 `IpDecisionCache` 冲突标记 + TCP/443 TLS SNI / TCP/80 HTTP Host 零拷贝嗅探 + 三路分发（`DIRECT` 受保护直连 / `ProxyPool` / `ExitGroup`）。
3. **热更新与 OpenWrt 优化**：实现 `RULE-SET`（`.list`/`.yaml`）与 Geo 数据库防墙拉取、校验、原子写盘、`ArcSwap` 无锁热替换、按需裁剪加载与内存/Flash 压测。
4. **CLI 工具链**：实现 `easytier-cli route import-clash` / `explain` / `reload` / `stats`。

#### Phase C：多平台打磨、IPv6 双栈与生态完善
1. **全平台路由适配器**：补齐 macOS（`PF_ROUTE` + `IP_BOUND_IF`）与 Windows（`CreateIpForwardEntry2` + `IP_UNICAST_IF`）动态路由与默认网关切换监听。
2. **IPv6 完整支持**：实现 `ipv6_mode = "auto" | "prefer_v4" | "dual_stack"`、`IP-CIDR6` 与 `/128` 动态路由。
3. **机场 UDP 扩展**：为 `easytier-proxy` 补齐 `UdpProxyConnector`（SOCKS5 UDP ASSOCIATE / SS-2022 UDP / VLESS UDP）。
4. **集中管理集成**：通过 `easytier-web` / `api_manage.proto` 支持配置下发与可视化观测。

---

## 6. 实机多容器验收方案

为避免纸上谈兵，验收环境在单台 Linux 宿主机上通过 Docker Compose / 独立 `netns` 搭建真实多节点拓扑（所有网络行为均为真实内核路由与真实协议栈）：

### 6.1 拓扑设计

```mermaid
flowchart LR
    subgraph CN["模拟国内网络 (198.51.100.0/24)"]
        Client["client-cn<br/>EasyTier Split-Route Client<br/>SO_MARK=0x51a0, table 100"]
        DnsCN["dns-cn<br/>对海外域名返回投毒 IP<br/>对国内域名返回真实 IP"]
        TargetCN["target-cn<br/>国内 HTTP/UDP 服务"]
    end

    Border["border-hk<br/>zone:border-hk 边界中继"]

    subgraph Overseas["模拟海外网络 (203.0.113.0/24)"]
        ExitUS1["exit-us-1<br/>tags:[us-ai, us-general]<br/>disable_relay_data=true"]
        ExitUS2["exit-us-2<br/>tags:[us-ai] (备选)"]
        ExitJP["exit-jp-1<br/>tags:[jp-media]"]
        Airport["airport-ss2022<br/>独立 SS-2022 / VLESS 服务端"]
        CdnShared["cdn-shared-ip (203.0.113.50)<br/>同 IP 托管 3 个 TLS SNI 站点"]
        TargetUS["target-overseas<br/>HTTP/HTTPS + FullCone UDP + ICMP"]
    end

    Client --- DnsCN
    Client --- TargetCN
    Client --- Border
    Client -. "SS-2022/VLESS" .-> Airport
    Border --- ExitUS1
    Border --- ExitUS2
    Border --- ExitJP
    ExitUS1 --- TargetUS
    ExitUS2 --- TargetUS
    ExitJP --- CdnShared
    ExitUS1 --- CdnShared
    Airport --- CdnShared
```

### 6.2 验收测试矩阵

| 编号 | 验证项 | 操作步骤 | 预期结果（硬门槛） |
| --- | --- | --- | --- |
| **T1** | **默认关闭零影响** | `client-cn` 以默认配置（`cat_proxy.enabled = false`）启动 | `ip rule` 无新增、`table 100` 不存在、内存增量 `< 1 MiB`、原有组网与静态 `exit_nodes` 行为不变 |
| **T2** | **国内直连零损耗** | 开启分流，在 `client-cn` 对 `target-cn` 执行 `curl` 与 `iperf3` | `tcpdump -i easytier0` 捕获到 `0` 个发往 `target-cn` 的数据包；吞吐与延迟与直连基线误差 `< 2%` |
| **T3** | **防污染分流 DNS（无 Fake-IP）** | 在 `dns-cn` 注入对 `ai.example.org` 的虚假解析，客户端执行 `dig` + `curl` | 客户端拿到 `exit-us-1` 经 `ExitDnsRpc` 返回的真实海外 IP（非投毒 IP、非 Fake-IP），且 `table 100` 自动出现该 IP 的 `/32 -> easytier0` 路由 |
| **T4** | **真 L3 全协议走 Exit Node** | 对 `target-overseas` 分别执行 `curl` (TCP)、`ping` (ICMP)、QUIC/HTTP3 请求与全锥形 UDP 回显测试 | 全部成功；`target-overseas` 观测到的源 IP 均为 `exit-us-1`；长连接期间 `exit-us-1` 延迟微调时 `ExitFlowBindings` 保持源 IP 不漂移 |
| **T5** | **`disable_relay_data` 正交性** | `exit-us-1` 开启 `disable_relay_data = true` 且 `tags = ["us-ai"]` | `client-cn` 访问 `us-ai` 出口正常；但另一节点尝试把 `exit-us-1` 当 mesh 中继转发给 `exit-jp-1` 时被拒绝 |
| **T6** | **防串区有序降级链** | 断开 `exit-us-1` 公网（触发探针失败）；再断开 `exit-us-2` | 第一次断开：新流自动切至 `exit-us-2`；第二次断开：`us-ai` 组按 `fail_action = "reject"` 返回不可达，**绝不泄露到 `exit-jp-1` 或 `client-cn` 物理直连** |
| **T7** | **共 IP CDN SNI 嗅探分流** | 同 IP `203.0.113.50` 托管 `cn.cdn.example.com` (`DIRECT`)、`ai.cdn.example.com` (`us-ai`)、`jp.cdn.example.com` (`jp-media`)，依次发起 HTTPS 访问 | `cdn-shared-ip` 分别记录到来自 `client-cn` 物理口、`exit-us-1`、`exit-jp-1` 的三个不同源 IP，互不串区 |
| **T8** | **第三方机场池融合** | 配置 `jp-media` 仅启用 `airport-ss2022`；发起 HTTPS 与 QUIC/UDP 443 访问 | TCP/443 经 `CatProxySmoltcpTerminator` + `easytier-proxy` 成功出网；UDP/443 触发快速回退至 TCP/443 无卡顿 |
| **T9** | **严格 First-Match-Wins & `no-resolve`** | 构造「精确域名在泛后缀前」「`IP-CIDR(..., no-resolve)` 在 `DOMAIN-SUFFIX` 前」等 10 组边界规则 | `route explain` 与真实发包结果 100% 匹配 Clash 预期，且带 `no-resolve` 的 IP 规则不触发对 `dns-cn` 的冗余查询 |
| **T10** | **热更新零断流 + OpenWrt 预算** | 在 `iperf3` 持续传输期间触发 `route reload --fetch` 更新规则集；限制容器内存 128 MB（模拟 OpenWrt） | 活跃 TCP 流零重置、零丢包抖动；新规则在 `< 100ms` 内对新连接生效；常驻 RSS 增量 `<= 10 MiB` |
| **T11** | **路由环路防死锁与优雅清理** | 模拟将 `border-hk` IP 也误配入代理 CIDR；随后向 `client-cn` 发送 `SIGTERM` | 因 `SO_MARK` 排除 `table 100`，隧道本身不发生环路死锁；退出后 `ip rule` 与 `table 100` 残留为 `0` |
