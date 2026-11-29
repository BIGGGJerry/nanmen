# 南门DNS 解耦重构方案 v2.3（施工版）

节点能力对齐小火箭，去广告能力对齐 Loon；配置、节点、运行状态彻底解耦。
不推倒重写，基于 **3.7.1（versionCode 161，用户上传权威基线）** 渐进重构。

v2.2 → v2.3（评审通过，补四条实施硬约束，不改架构）：
①选择槽按永久本地 nodeId 定位，SID 仅用于订阅继承匹配；②transport 归一只小写协议/Host/SNI，path/serviceName 保留大小写，ws/h2/grpc 与 tls 组合记录；③嗅探超时=停止恢复域名，仍走 IP/端口/FINAL 匹配，补等待耗时与超时率验收；④Loon 兼容口径改为「兼容清单内 API+回归模块过测，未支持 API 明确报错并显示模块名」。

v2.1 → v2.2 修订（评审五点）：
①节点库明确全局唯一，与配置/预设/导入导出无关；②LRU 只缓存策略决策，不缓存 sid/outbound；③稳定ID 加入规范化 transport 并处理重复 SID；④「3.6.9 已做」全部落源码核验（含边界）；⑤性能验收限定纯规则决策、冷热分开测。交付改为 APK + 完整源码包。

v2 → v2.1 修订（保留）：取消「切换配置文件」，单份配置 + 规则源/模块条目启停排序，导入导出仅作备份分享。
v1 → v2 修订（保留）：按组选择槽、稳定ID、ECH 边界、规则索引+LRU 并入 P0。

---

## 一、三类数据独立管理

| 数据 | 负责内容 | 落盘 |
|---|---|---|
| 节点库 | 订阅源（可多条）、节点、分组、**各组当前选择（nodeId）**、测速结果 | **全局** `nodes/nodes.json` + `nodes/selection.json` |
| 配置 | **唯一一份**：分流规则、规则源条目（含启停/排序）、模块条目（含启停/排序）、白名单、FINAL | `config.json`（**不含 nodes/selected**） |
| 运行状态 | 连接统计、DNS 缓存、熔断、日志、动态证书 | 内存 + 运行期缓存目录 |

要点：
- **节点库全局唯一**，不绑定任何配置名/预设名；配置导入、导出、恢复、重置一律不触碰 `nodes/` 目录。（v2 的 `<profile>.nodes` 命名废弃，消除「切配置换节点」歧义。）
- 没有第二份配置。关规则源/模块只是条目 `enabled=false`；调顺序只改 `order`。
- 远程规则正文和模块正文分别缓存，不写进配置。
- 导入/导出配置 = 备份/分享/恢复，不影响节点库与各组选择。

### 单配置安全网（P0 必做）

1. 导入、恢复、批量启停/排序前自动创建不可变配置快照，保留最近 10 份。
2. 导入先解析校验并预览差异，列出失效规则、未知策略和缺失组；确认后原子替换。
3. 应用失败自动回滚上一快照，全程不得修改 `nodes/`、`selection.json` 和当前代理出口。
4. 快照只用于备份恢复，不形成第二份日常配置。

## 二、节点采用小火箭模式（按组选择槽）

配置只写逻辑策略（单份，不换文件）：

```ini
[Rule]
RULE-SET,https://规则源/reject.list,REJECT
RULE-SET,https://规则源/proxy.list,PROXY
GEOIP,CN,DIRECT
FINAL,PROXY
```

选择槽按策略组独立，**槽内存永久本地 nodeId**（入库时生成的 UUID，落盘后永不随订阅排序/改名变化）；SID 只用于订阅更新时的匹配继承，不作槽定位：

```json
selection.json = {
  "PROXY":      "<默认组选中节点nodeId>",
  "🤖 OpenAI":  "<美国LA节点nodeId>",
  "🎬 流媒体":  "<nodeId>"
}
```

运行时解析：`规则 → 组名 → 该组选择槽(nodeId) → 节点 → 代理出口`。`PROXY` 即默认组；DIRECT/REJECT 不过槽。

行为约定：
- 切换节点：只原子替换该组出口指针；不改配置、不重载规则、不清决策缓存。
- 更新订阅：只更新节点库；按稳定ID继承各组选择，改名不影响。
- 启停/排序规则源或模块：只重建规则（generation+1），不碰节点、不清选择。
- 槽内节点被删除：回退该组首个可用节点并提示失效；组空→Missing→BLOCK，绝不静默 DIRECT。
- 新连接用新节点，旧连接自然结束。

### 稳定ID算法（v2.3：transport 组合 + 大小写语义 + nodeId 定位）

```
transport = 组合记录（ws/h2/grpc 与 tls 叠加，不互斥）：
  传输层：ws → "ws:" + path + "@" + host头
          h2 → "h2:" + path
          grpc → "grpc:" + serviceName
          裸tcp → ""
  安全层：tls → "+tls:" + sni（无则 "+tls:"）
  例：ws+tls → "ws:/path@host.com+tls:sni.com"

归一规则（v2.3 收紧）：
  - 仅 协议类型 / Host头 / SNI 做小写、去默认端口归一；
  - WS/H2 path 与 gRPC serviceName **保留大小写与路径语义**（不去尾斜杠、不小写）；
  - 不含 obfs/指纹等易变参数。

sid = sha256( kind | server | port | secret | transport ) 前16位hex
secret = uuid / password
```

**nodeId 与 sid 分工（v2.3 硬约束1）**：
- 每个节点入库时生成**永久本地 nodeId（UUID）**，落盘后不随订阅排序/改名变化。
- `selection.json` 存 **nodeId**；sid 仅用于订阅更新时的匹配继承。
- 重复 SID 的节点也能凭 nodeId 稳定手选（不依赖库内序号，序号会随订阅排序漂移）。

**重复 SID 处理**（不假设唯一）：
- 入库时建 `sid → [nodeId]` 索引；同 sid ≥2 个节点 → 标记 `ambiguous`。
- 选择继承三级匹配（继承结果写回 nodeId）：
  1. sid 精确命中**且唯一** → 继承其 nodeId（改名无感）。
  2. sid 未中或 ambiguous，但 `(kind, server, port)` 唯一匹配 → 视为凭证/transport 轮换，迁移 nodeId 并记录映射。
  3. 多重匹配或无匹配 → 不迁移，槽标记失效，走组内回退并提示。
- `ambiguous` 节点自动继承不认，但可凭 nodeId 手动选择。

旧数据迁移：一次性把旧 `.conf` 内嵌 nodes/selected 拆到全局 `nodes/`，按旧名字恢复选择绑定，再按节点实际字段计算 SID；迁移失败保留原文件可回滚。

## 三、分流采用连接级路由

```
本地白名单/自定义规则
  ↓
模块规则（按模块 order）
  ↓
全局规则源（按规则源 order）/ DOMAIN / GEOIP
  ↓
FINAL
```

- 域名优先于 DNS 解析，首条命中即停。
  【已核验】engine.rs:970 `domain_order` 两阶段排序存在，默认 `mode="rule"`（config.rs:91）生效；仅 rule 模式启用，filter_only 无此阶段（该模式全本直连，语义自洽）。
- DIRECT：本地 DNS 解析后直连。
- PROXY：**域名原样交节点远端解析**，本地不预解析；仅 IP-only 流量按 IP 经节点拨号。摆脱本地污染 IP（2001::1 类）。【P0 新做】
- REJECT：连接层直接拒绝；DNS 拦截作前置优化，双层并集生效。【P0 补齐嗅探边界】
- 规则源缓存、校验后原子更新，失败保留上一版。
  【已核验】Actions.kt:877 `syncRuleSources`：ETag/If-Modified-Since 条件请求、304 跳过、单源失败保留旧文件；Actions.kt:1682 启用源每 12h 到期刷新。
- UI 启用态绑定内核实际加载条数，杜绝「显示启用、实际 0 条」。【P0 新做】
- 不再依赖全局关 AAAA 或 Fake-IP 才能保证代理可用。

### 连接层域名可观测性边界

- sniff 从「443/80 或有 DNS 反查」扩为**全端口 TCP 首包探测**（TLS SNI / HTTP Host / absolute-URI），等待预算沿用 SNI_WAIT_MS。【P0 扩展，现状 netstack.rs:2656 仅条件触发】
- **嗅探超时 ≠ 放行（v2.3 硬约束3）**：超时只表示「停止恢复域名」，随后仍须按 IP/端口规则与 FINAL 正常匹配，绝不因超时而跳过规则直接放行。Server-first 协议超时后 domain=None 进入 IP 阶段。
- **嗅探延迟验收（v2.3 新增）**：记录嗅探等待耗时分布与超时率，全端口嗅探不得引入明显连接延迟（P95 等待 ≤ SNI_WAIT_MS，超时率单列报告）。
- UDP/QUIC：从 QUIC Initial 解 SNI。
  【已核验但有边界】quic.rs `initial_sni` 存在且已接线（netstack.rs:2411），**但仅 dst.port==443、仅 QUIC v1**；v2/0-RTT/分片 ClientHello 返回 None。P0 扩到全端口；解不出的走 DNS∪IP 兜底，不承诺覆盖。
- **ECH / 无 SNI 盲区**：连接层拿不到域名时必然漏，由 DNS 层 + 广告 IP 规则集（IP-CIDR/IP-ASN）兜底；验收按「DNS 层 ∪ 连接层」并集口径。

### 规则匹配性能（并入 P0）

- 加载期把 DOMAIN / DOMAIN-SUFFIX 按 action 分桶进 exact+suffix 哈希（复用 `DomainSet`）；KEYWORD/REGEX/LOGIC/SCRIPT 保留有序回退，顺序语义不变。
- IP-CIDR 排序区间 + 二分（CN 库已有同款，推广到全部 IP 规则）。
- **LRU 决策缓存**：
  - key = (domain|ip, port, proto, uid)，容量 4096。
  - **value 只存策略决策**：`Action`（组名 / DIRECT / REJECT）+ 归因信息；**绝不存 sid/outbound/节点引用**。节点解析发生在缓存命中**之后**（组→槽→节点），因此切节点天然不影响缓存正确性，无需清缓存。
  - 规则/规则源/模块变更 generation+1 整体失效。
- 验收口径见底线 11：纯规则决策、冷热分测。

## 四、去广告采用 Loon 模块管线

支持模块中的：
- [Rule]：连接级拦截，不并入 DNS。
- [URL Rewrite]：改写、拒绝、本地响应。
- [Script]：请求与响应脚本。
- [MITM]：只对模块声明的 hostname 解密。
  【已核验】mitm/mod.rs:316 `should_mitm(host)` / `should_mitm_uid(host,uid)` 按域名+UID 门控。

P1 补充：
- MITM 解出的 UA/URL 喂进规则匹配，落地 USER-AGENT / URL-REGEX（Loon 语义：延后到其他类型未命中后匹配）。
- **Loon 脚本 API 兼容层（v2.3 硬约束4，口径收紧）**：实现**兼容清单内** API（`$request/$response/$persistentStore/$httpClient/$notification/argument` 等，清单随 P1 公布）并以回归模块集过测为准；**未支持 API 明确报错并显示模块名**，不承诺「现有 Loon 模块全部直接跑」。格式对齐≠生态对齐，部分 API 实现≠完整兼容。

## 五、壳层与内核同步收敛

```
NodeRepository     订阅源(多条)+筛选/重命名、节点、分组、各组选择槽、稳定ID、测速
ConfigRepository   单份配置：规则、规则源条目、白名单、FINAL、导入导出
ModuleRepository   模块条目：启停、排序、正文缓存
RuntimeRepository  统计、日志、熔断、证书
```

壳核接口：

```
selectNode(group, nodeId)     只切该组出口（selections 写锁，原子）
setRuleSource(id, enabled)     规则源启停（重建规则 + generation+1）
reorderRuleSources([...])      规则源排序（同上）
setModule(id, enabled)         模块启停
reorderModules([...])          模块排序
reloadRuleBodies()             仅拉取更新规则正文（原子替换）
```

内核 `cfg.selected: Option<String>` 改为 `selections: HashMap<组名, nodeId>`；`Action::Proxy/Group` 按槽解析；Missing→BLOCK 保留（lib.rs:947 已核验）。

页面三条主线：节点、分流、模块。
- 节点页：订阅源（多源、筛选、重命名）、节点列表与延迟、分组与选择。
- 分流页：规则源列表（开关+拖拽排序+实际条数）、本地规则、FINAL。
- 模块页：模块列表（开关+排序）、MITM hostname。
- 高级设置：DNS、AAAA、Fake-IP、证书、熔断。

首页只显示「当前节点（默认组）」。

## 六、实施顺序

**P0（交付 3.7.2 / versionCode 162，基线 3.7.1/161）**

3.7.1 现状核验：`config.rs:27 group_selections` 与 `strategy.rs:454/524` 已有按组槽雏形，但**值仍为节点名**、且经 `ConfigStore.kt:414` 写进配置 JSON（违反「配置不含选择」）；`NodeRepository.select` 仍按名、无 nodeId/全局节点库；嗅探仍条件触发（netstack.rs:2656）、PROXY 仍本地解析（outbound.rs:311/314）。P0 在此基础上迁移，不重做组槽骨架。

1. 全局节点库拆分 + 永久 nodeId + 稳定ID（含 transport/冲突）+ selection.json + 旧数据一次性迁移（可回滚）。
2. 组槽值由节点名迁到 nodeId，并移出配置 JSON 到全局 nodes/selection.json；selectNode 原子切换（配置哈希不变）。
3. PROXY 远端解析（域名交节点，本地不预解析）。
4. 连接级 REJECT：TCP sniff 全端口 + 预算；QUIC Initial SNI 扩全端口；DNS∪连接双层。
5. 域名哈希索引 + IP 区间二分 + LRU 决策缓存（只存策略）。
6. 规则源 UI 启用态绑定内核实际条数。

**P1**：模块管线收口、Loon 脚本 API 兼容层、UA/URL-REGEX 入匹配、GEOIP 多国/ASN、多订阅源筛选/重命名、url-test 自动切换。
**P2**：节点页、分流页、模块页三页替换。

**每批交付：APK + 完整源码包**；Rust/Kotlin 测试全过、双 ABI 重编。

## 验收底线

1. 切换节点后配置哈希不变。
2. 启停/排序规则源或模块，节点库与各组选择不变，无需换文件、无需重连 VPN。
3. 订阅更新不丢选择（改名按 sid 继承），节点失效不静默直连。
4. Google 等代理域名不再先使用本地污染 IP。
5. 广告域名即使走 HTTPDNS，也能在连接层拒绝（ECH/QUIC-v2 盲区按 DNS∪连接并集）。
6. MITM 只处理模块声明域名。
7. 规则更新/关闭失败，UI 显示条数与内核实际条数一致。
8. OpenAI 组与其他组可各自钉不同节点，互不影响。
9. 凭证轮换 `(kind,server,port)` 唯一匹配则选择迁移；重复 SID 不自动继承、凭 nodeId 手动可选。
10. 切节点不清决策缓存（缓存值不含节点）；规则源/模块变更缓存整体失效。
11. **性能分测**：基准只测纯规则决策（排除 DNS/嗅探/拨号），1 万条规则——
    - 冷缓存（LRU 全 miss，走索引/扫描路径）P95 < 0.1ms；
    - LRU 热命中单独记录（目标 P95 < 0.01ms）；
    - 两组数据都进基准报告，禁止用热命中掩盖全表扫描成本。
12. 旧 `.conf`（内嵌节点）迁移后功能等价，失败可回滚原文件。
13. 导入/导出/恢复配置不改全局节点库、不改各组选择。
14. **nodeId 定位（硬约束1）**：选择槽存 nodeId；订阅排序/改名后槽不漂移；重复 SID 节点凭 nodeId 稳定手选。
15. **嗅探超时语义（硬约束3）**：超时后仍按 IP/端口/FINAL 匹配，不跳过规则放行；嗅探等待 P95 与超时率单列报告。
16. **Loon 兼容口径（硬约束4）**：兼容清单内 API + 回归模块集过测；未支持 API 明确报错并显示模块名，不宣称全生态直接跑。
17. **单配置安全网**：导入预览明确列出差异与未知策略；导入、恢复或批量操作失败自动回滚，最近 10 份快照可恢复，且节点库、各组选择和当前出口不变。
18. **嗅探延迟对照**：同一用例分别测量开启与关闭嗅探的连接建立延迟，除 P95 等待与超时率外，报告新增延迟对照增幅。

---

最终用户只需要理解一句话：**节点决定走哪里，分流决定谁走哪里，模块决定拦什么和改什么。**
> （注：部分内容由豆包 AI 生成）