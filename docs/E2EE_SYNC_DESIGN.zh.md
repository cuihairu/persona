> [English](https://github.com/cuihairu/persona/blob/main/docs/E2EE_SYNC_DESIGN.md) | **中文**

# E2EE 同步设计稿（阶段 0）

> 状态：**设计稿，阶段 1–4 均已落地（2026-09，逐阶段状态见 §11 表）**。本文是
> TODO「第 3 步」（Connect endpoint + E2EE sync + SRP 设备认证）的开工文档：把四个
> 必须先拍板的设计决策定下来，并给出实施阶段映射与威胁模型登记骨架。当前活跃的
> 后续批次是跨设备同步（[`sync-group-mode.md`](https://github.com/cuihairu/persona/blob/main/docs/sync-group-mode.md)）——S2 把现有
> 快照+LWW oplog 管线向指令流（op_id 幂等+位点续传）收敛。
>
> 相关文档：[`ROADMAP.md`](https://github.com/cuihairu/persona/blob/main/docs/ROADMAP.md) Milestone 6、[`REMOTE_AUTH.md`](https://github.com/cuihairu/persona/blob/main/docs/REMOTE_AUTH.md)
> （既有 SRP 抽象与 mock）、[`STORAGE_AND_SYNC.md`](https://github.com/cuihairu/persona/blob/main/docs/STORAGE_AND_SYNC.md)（用户视角
> 的现状）、[`THREAT_MODEL.md`](https://github.com/cuihairu/persona/blob/main/docs/THREAT_MODEL.md)（「备份保管端点」与「Travel Mode」
> 的诚实边界先例）。

## 1. 目标与非目标

**目标**

1. 多台设备对**同一 Persona 工作区**做凭据级增量同步；服务器只见密文与最小元数据。
2. 同步层与主密码**解耦**：换主密码是纯本地操作，不触发全网重包。
3. 设备加入/移除有明确流程；移除的爆炸半径诚实登记（见 §9）。
4. 复用既有资产：per-item key 信封结构、server 骨架、`RemoteAuthProvider` 抽象、
   fail-closed 惯例、备份保管链（不打断它）。

**非目标（第一阶段明确不做）**

- **CRDT / 字段级合并**：凭据是原子整体，冲突保双版本供用户裁决（§7）。
- **防恶意/被攻破服务器的篡改与回滚**：与备份保管同一边界——客户端不做新鲜度
  校验，不宣称防服务器操作者。
- **设备私钥签名 oplog**（防服务器伪造历史）：远期项，见 §12。
- **附件文件体同步**：v1 只同步库内行数据；附件走既有备份通道（其 v1 边界一致）。
- **移动端**：desktop 与 CLI 先行，mobile FFI 不动。

## 2. 信任模型

- **信任根 = 主密码 + 每设备私钥**。解锁本地库靠主密码；解开同步密文靠设备私钥
  （拆 group key 信封）→ group key → item key。二者独立存放、独立轮换。
- **服务器定位 = 纯中继 + 密文保管**。它存储 oplog、设备公钥、信封，但不持有
  任何能解密同步数据的密钥；不承担合并裁决（裁决在客户端，§7）。
- **服务端可见面**（完整清单见 §9）：密文载荷、item 的 UUID、类型枚举、Lamport
  计数、时间戳、设备公钥、信封尺寸。**无任何明文名称/URL/用户名**——同步条目把
  元数据也封进密文区，可见面严格小于本地 SQLite（后者元数据列是明文，
  STORAGE_AND_SYNC 已如实说明）。

## 3. 决策记录

### DR-1 设备密钥：独立生成，存 OS keyring（否决：主密码派生）

每台设备在**加入同步时生成一次性 X25519 密钥对**：私钥 32 字节随机数存 OS
keyring（service 名 `persona-device`，与既有 `persona-biometric`/`persona-sync`
并列）；公钥随设备注册上服务器。

- **为何不派生自主密码**：派生意味着换主密码 = 每台设备的公钥全变 = 全部信封
  重包 + 全设备重注册——把「换密码」从本地操作升级成全网迁移。设备身份密钥是
  长期凭证，不应与可更换的认证口令耦合（1Password 的账户密码与设备 Secret Key
  分离是同款思路）。
- **keyring 缺失的 fallback**（headless CLI/容器）：经显式 `--device-key-file`（规划中，未实现；现仅有 `core/src/sync/` 注释提及，无 CLI flag）
  落盘 0600 文件，命令输出红色警告「该文件等同设备私钥，泄露即设备被冒用」。
  无 keyring 又不给文件参数 = 同步功能不可用（fail-closed，不静默生成临时密钥）。
- **密钥丢失** = 该设备身份作废：重新走加入流程即可，不牵连其他设备。
- **算法与依赖**：`x25519-dalek`（dalek 家族，公开审视充分）+ `hkdf`（RustCrypto，
  与已有 `sha2` 配套）+ 既有 `aes-gcm`。信封格式（`persona-dev-env-1`）：
  `ephemeral_pub(32) ‖ AES-256-GCM(key = HKDF-SHA256(x25519(eph, device_pub),info="persona-dev-env-1"), plaintext = group key)`。组合层自写约 30 行，
  round-trip + 篡改 + 跨设备失败路径测试覆盖；不为此引入 HPKE 重依赖（远期可选）。

### DR-2 设备认证：SRP-6a + RFC 5054 4096-bit group 起步（OPAQUE 列远期升级）

实化 `core/src/auth/remote.rs` 的 `RemoteAuthProvider`（现为 129 行纯 mock）：

- **协议**：SRP-6a，RFC 5054 4096-bit group（有官方测试向量，跨实现互通）。
  数学内联实现在 `core/src/auth/srp.rs`（原拟采用的 RustCrypto `srp` 0.6 crate
  因 digest 生态漂移未采用、已不在依赖中），握手哈希 SHA-256；实现正确性由
  RFC 5054 附录 B 官方向量（1024-bit/SHA-1 interop 向量）回归锁定。
- **防 verifier 泄露离线爆破**：客户端先对「主密码 ‖ 域分隔盐
  （`persona-srp-v1` ‖ 服务器 salt）」做 Argon2id（Argon2id v19，m=19 MiB、
  t=2、p=1——argon2 crate 默认参数，与本地密码验证哈希同族；本地库解锁是
  另一条 PBKDF2-600k 路径，算法与参数都不同，见 `KEY_HIERARCHY.md`；较备份
  文件 KDF 的 64 MiB/t3 轻，因登录路径高频执行）得到 SRP 私钥 x——服务器存
  的是 SRP verifier，泄露后离线猜解的成本 ≈ Argon2 成本，与本地密码验证同级。
- **会话**：SRP 握手成功 → 双方派生会话密钥 → 客户端用它换取短期 access token
  （TTL 分钟级），后续请求 `Authorization: Bearer`。锁户对齐本机 5 次语义。
- **兼容硬约束**：既有 `PERSONA_SERVER_TOKENS` Bearer 路径**保留共存**——备份链
  （push 无需解锁主密码）与事件上报不打断；SRP 是同步端点的认证方式，不是
  全端点的前置改造。
- **crate 现状（2026-09 调研，选型依据）**：RustCrypto `srp` 0.6 可用但维护缓慢
  （PAKEs 仓库标注 "USE AT YOUR OWN RISK"，0.7 停在 rc、随依赖漂移编不过）；活跃
  替代有 `srp6-rs`。实际落地：不引任何 SRP crate——按 `srp` 0.6 公式把 SRP 数学
  内联进 `core/src/auth/srp.rs`，调用方经 `RemoteAuthProvider` seam 隔离可整体换
  实现，正确性由 **RFC 5054 官方测试向量做回归**。**OPAQUE（`opaque-ke` 4.x，
  RFC 9807 已定稿、防服务器模拟攻击且 verifier 不可离线爆破）列为远期升级**——
  实现重、依赖链深，等同步链路稳定后评估；seam 层已为此留位。

### DR-3 信封方向：组密钥层级（否决：逐 item 逐设备收件人列表）

- **同步组密钥（group key）**：随机 256 位，工作区一份，**永不明文离开设备**——
  在服务器上只以「设备信封」形态存在（每台设备一个，用该设备 X25519 公钥包裹，
  DR-1 格式）。
- **同步条目**：`{密文载荷（item key 加密）, item key 信封（group key 包裹）}`。
  与本地行的唯一差别是包裹密钥：本地 `wrapped_item_key` 是 master key 包的
  （`key_hierarchy.rs`），传输版是 group key 包的——**同步格式因此与主密码彻底
  解耦**（换主密码只影响本地包裹，DR-1 的派生方案若被采纳则无此优点）。
- **新设备加入 = O(1) 重包**：任一现有设备拆出 group key → 用新设备公钥包一个
  新信封上传。否决逐 item 收件人列表（N 设备 × 全部 item 的信封膨胀）的原因
  在此——1Password 的 vault key 层级是同款结构。
- **设备移除的诚实边界**：被移除设备已知道 group key，**已同步历史的密钥不可
  追溯撤销**。真正的移除 = 手动触发「安全轮换」（rotate group key + 全量重包 +
  各设备重新拉取），已于 2026-09 阶段 3d 落地（`SyncSession::rotate_group_key`：
  先以服务器 epoch 乐观锁抢占互斥（rotate-begin，2026-09-24，见 §12-2）→
  drain 旧组密文上线 → 为每个仍授权设备重封新信封 → 全量重包推空；
  桌面「轮换组密钥」入口 + 诚实边界确认文案）。吊销与轮换分离：第一阶段
  只做「吊销该设备的认证与访问」，轮换是事后手动的一步。

### DR-4 冲突解决：LWW + 客户端 Lamport 时钟（否决：服务器裁决 / CRDT）

- **全序**：每条 item 携带 `(lamport: u64, device_id: UUID)`。本地写 = 本机
  lamport + 1；pull 时本机 lamport = max(本机, 收到值)。比较：lamport 大者赢；
  相等则 device_id 字典序定胜负——**两端独立计算结果必然一致**。
- **时钟来源**：只信客户端 Lamport 计数，不信任何服务器/墙钟；时间戳仅展示。
- **真冲突**：同一 item 两个版本 lamport 相同且来自不同设备（离线双编辑典型
  形态）→ **保双版本**：胜者占主位，负者以「冲突副本」入同 item 的冲突区
  （`conflict_of` 字段），用户在 UI 裁决合并或取舍（裁决 UI 属阶段 3；阶段 2
  core 层先保证双版本不丢、不静默覆盖）。
- **删除 = tombstone**：删除记墓碑条目（含 lamport），防止离线删除被旧版本
  复活；墓碑按保留策略惰性清理。
- **服务器角色**：只存 oplog、按游标转发，**不做任何胜负判定**——与「服务器
  不可信」一致；让服务器裁决意味着把合并语义交给一个我们拒绝信任其诚实的组件。

## 4. 密钥层级（全图）

```
主密码 ──PBKDF2-HMAC-SHA256 (600k)──> master key ──包──> item key ──加密──> 本地载荷与元数据
                                        （本地存储，现状不变；Argon2id 仅用于密码校验哈希）
                     (验证: Argon2 哈希)    │
                                            └──加密──> 附件文件体            （现状不变）
group key（随机 256b，不落盘不明文上服务器）
  ├──包──> item key（同步传输格式）
  └──被每设备 X25519 公钥包──> device envelope（服务器存这个）
设备私钥（X25519，随机生成，keyring persona-device / 0600 文件 fallback）
主密码 ──Argon2id──> SRP x ──SRP-6a 握手──> 短期 access token              （认证层，DR-2）
```

## 5. 同步协议

**oplog 条目**（服务器逐条存储，独立于 change_history——那是本地审计，含明文
元数据，永不直接上同步通道）：

```
SyncOp {
  op_id: uuid,          // 幂等去重键
  item_id: uuid,
  kind: enum,           // credential | identity | passkey | …
  op: put | delete,     // delete 时 payload 为空（tombstone）
  lamport: u64,
  device_id: uuid,
  timestamp: rfc3339,   // 仅展示，不参与排序
  payload: Option<{ ciphertext: bytes, wrapped_item_key: bytes }>,  // 全密文
}
```

### 回收站（软删）语义（2026-12-24 定案，EXT-1P-060）

动机：此前 persona 没有软删——`delete_credential` 是硬删（凭据行 + 附件级联 +
历史清理），`restore_credential_version` 只对**活条目**做元数据版本恢复、删除行
不带 `new_state`。对标件（1Password）的 Trash 是核心交互面，缺失会让「误删即永失」
成为产品风险。定案取**软删 + 保留载荷**（而非「历史重建只恢复元数据轮廓」）：
后者无法还原秘密本体，等于没有恢复。

三态生命周期，全部在既有 LWW 上表达，**不引入新的裁决维度**：

| 状态   | 本地 `credentials` 行    | oplog 条目                                                     |
| ------ | ------------------------ | -------------------------------------------------------------- |
| 活     | `deleted_at IS NULL`     | `put`，`deleted_at = NULL`                                     |
| 回收站 | `deleted_at = <rfc3339>` | `put`，**载荷保留**（密文 + 包裹 item key），`deleted_at` 非空 |
| 已清除 | 行物理删除（同硬删）     | `delete` 墓碑，payload 为空                                    |

- **软删（移入回收站）**：本地行保留并打 `deleted_at`，同步侧发一条带
  `deleted_at` 的 `put`，`ciphertext` 与 `wrapped_item_key` **必须非空**——恢复
  要逐字节还原条目内容。
- **恢复**：再发一条 `deleted_at = NULL` 的 `put`，lamport 更高即按 LWW 在**所有
  设备**上复活（含从未见过该删除的设备）。
- **彻底清除（purge）**：走既有 `delete` 墓碑（保持 LWW 防复活），并物理删除本地
  凭据行、附件与**本机为该条目保留的全部非墓碑载荷行**，使密文不可恢复；墓碑仍按
  DR-4 阻止离线旧版本复活。
- **读面**：列表、搜索、建议/填充一律排除 `deleted_at IS NOT NULL`；回收站列表
  只出元数据（id / 名称 / 类型 / `deleted_at`），永不带秘密。
- **`deleted_at` 不参与排序**：裁决序仍只有 `(lamport, device_id)`。`deleted_at`
  是载荷内的状态标记，与 `timestamp` 同属「仅展示」面。
- **向后兼容**：缺席 `deleted_at` 一律按「活」解释（旧客户端 / 旧 op）；旧客户端
  收到带 `deleted_at` 的 `put` 时**不得崩溃**，按「看起来已删」降级处理即可。
- **零知识不变**：wire 只多两个非密文元数据字段（`deleted_at`、`collection_id`），
  条目内容仍在密文载荷里；`collection_id` 是组织集合 RBAC 绑定（校验 `manage`
  权限用，不信任请求方自报），与 `org_attachments.collection_id` 同口径。
- **历史与审计**：移入回收站 / 恢复 / 彻底清除各记一条历史与审计事件，语义与
  删除同族。
- **已硬删的旧条目边界**：本条上线前已被硬删的条目没有保留载荷，**不可恢复**——
  回收站只覆盖软删之后的删除，文档与 UI 不得暗示历史条目可回捞。

**端点**（挂现有 axum server，`/api/v1/sync/*`，认证 = DR-2 的 SRP 会话 token）：

| 端点                       | 方法       | 用途                                               |
| -------------------------- | ---------- | -------------------------------------------------- |
| `/sync/devices`            | POST / GET | 注册（公钥+设备名）/ 列出                          |
| `/sync/devices/{id}`       | DELETE     | 吊销该设备                                         |
| `/sync/group-keys`         | GET / PUT  | 取全部设备信封 / 上传本设备的 group key 信封       |
| `/sync/oplog`              | POST       | push 本地新 oplog 段（≤500 条/批，沿 events 惯例） |
| `/sync/oplog?since=cursor` | GET        | pull 增量（游标分页）                              |

**推送/拉取语义**：push 按 `op_id` 幂等；pull 从 since 游标起增量。服务端按到达
顺序追加存储，不排序、不合并（DR-4）。body 上限沿用 server 既有 1 MiB/批；
`/sync/*` 子路由**没有解压层**（密文不可压，兼免第二个解压炸弹面），10 MiB
解压防线只挂在 events 子路由（`server/src/lib.rs` 分层注释，THREAT_MODEL 已
如实登记）。

**捕获点**：在 service 层写路径（与 change_history 相同的调用点）同步生成
oplog——元数据明文只留在本地 change_history，oplog 只持有 §5 的密文结构。

### 库级快照与指令压缩（S2 收口——2026-10-07 设计定稿，**2026-10-07 全链路落地**）

动机：oplog 是 append-only 指令流，新设备入组或长期离线后回归都要从游标
起步重放全量指令——个人凭据库生命周期内指令数可观（改名/开密码/收藏
每次都产生新 put），首同步时长随历史线性涨。快照 = 某一 seq 处的整库
状态包，让落后者「快照起步 + 点后增量」。

**实现进度**（2026-10-07）：00010 迁移 + server PUT/GET 端点（事务删
`seq ≤ S`，a30a2ca）；core 格式层 `LibrarySnapshotPayload`（seal/open
fail-closed + 零知识测试；条目 = oplog 视图充分集原 op，见下）；`SyncRemote` wire（HttpSyncRemote PUT/GET，404→None）；engine 原语
`upload_library_snapshot` / `install_library_snapshot`（哨兵游标续拉、
travel 双闸）；触发基线与阈值判定（迁移 018 `sync_state.last_snapshot_seq`
MAX 语义 + `UPLOAD_THRESHOLD_OPS` + `engine::library_snapshot_needed`）。
service 装配层（2026-10-07：`SyncSession::snapshot_payload` /
`install_snapshot_ops` + run_cycle 尾部阈值触发与 bootstrap 游标空时
装包；失败仅记日志不阻断）；双设备收敛等价性集成测试（core 内存
remote `snapshot_bootstrap_converges_like_full_replay` + 真 TCP
`sync_two_device_e2e::snapshot_bootstrap_plus_increment_converges_over_real_tcp`
——A 推满阈值触发真实生产上传路径，B 快照起步 pulled==0 且物化全量、
水位在覆盖位点、点后增量照常续拉，2026-10-10）。

**快照格式**（服务器只见一个 BLOB，零知识不变；**2026-10-07 实现修订**：
条目从初稿的「凭据表行快照」改为**本机 oplog 的视图充分集**）：

```
LibrarySnapshotPayload {          // bincode 后用 group key AES-256-GCM 整包加密
  created_at: rfc3339,
  ops: Vec<SyncOp>,               // 每条目：主位 op（put 或 tombstone）+ 未裁决冲突副本
}
```

打包原 op 而非凭据表行（装包 = 按 op_id 幂等入本地 oplog + 既有物化路径，
全链路复用）：

- **pending identity 不丢**：新设备缺身份行时物化会 `SkippedPendingIdentity`
  ——凭据表快照会把条目直接丢弃而其 op 已被压缩（真数据洞）；op 入
  oplog 与全量重放同款挂起重试。
- **冲突副本不丢**：未裁决双版本是「数据不丢」底线的一部分，快照点前的
  冲突 ops 同样会被压缩。
- **tombstone 在场防复活**（修订：初稿「tombstone 不进快照」作废）：
  `seq ≤ S` 被压缩后「点后增量」并不携带快照点前的删除，快照缺席删除
  会让装到非空库的设备复活已删条目。
- **LWW 全序原样**：op_id/lamport/device_id 原封搬运——「快照起步 + 点后
  增量 == 全量重放」按 `item_view` 逐条相等（收敛等价性锚点的口径）。
  被 GC 的旧版本视图中性，缺席不改变视图。

**LWW 衔接语义（FAQ 收口，2026-10-07）**：指令流（oplog）下冲突
**显式化**——真冲突（同 lamport 并发双写）双版本留驻 oplog，
`item_view` 推出 primary + conflicts，裁决 UI 消费；定型（非冲突
的先后写）**静默 LWW**——`compare_ops` 全序、回放顺序无关。
「静默 LWW 为可选项」落实在用户裁决界面：默认自动采高位，裁决
落到败方副本删除 = 用户显式认可 LWW 结果；不另开自动解决策略
开关。

**覆盖语义（竞态的核心解法，实现精化为水位口径）**：客户端**先推平本机
待推队列、再拉平远端增量**（`upload_library_snapshot` 内的周期顺序），
以收敛后的「本机已同步水位」（`local_watermark`，最后一条已消费 op 的
服务器 seq）为覆盖位点 S——快照声明覆盖 `seq ≤ S`。周期顺序保证服务器上
seq ≤ S 的每条 op 都已反映进本机状态（设计稿初版的「push acked seq」
口径会多 claim 并发设备的落点区间，水位口径严格不超 claim）；push/pull
之间其他设备的并发推送落在 `> S` 区间，拉取者从 S 增量补齐，无需分布式
快照点协议。客户端谎报 S 的威胁 = 组内设备本来就能推伪造条目（§2 信任
模型，组内互信），不新增防线。

**端点**（新增两条，认证与 `/sync/*` 同族）：

| 端点             | 方法 | 用途                                                                                               |
| ---------------- | ---- | -------------------------------------------------------------------------------------------------- |
| `/sync/snapshot` | PUT  | 上传密文包 + 客户端声明的覆盖位点 S；服务器事务内：写快照行、删被覆盖的旧快照、删 `seq ≤ S` 的 ops |
| `/sync/snapshot` | GET  | 返回最新快照 `{seq, ciphertext}`；无快照 404                                                       |

**与既有 oplog retention 合流（2026-10-07 修订，取代 410 重对齐方案）**：
服务器已有按天 retention（`enforce_oplog_retention`，「缩水子集也收敛」
宽容口径——游标后数据被删时，缺失部分靠各端本地事实源与重推幂等补齐）。
快照压缩与它同向且更准：PUT 快照事务内删 `seq ≤ S` 的 ops，语义与
「retention 删掉旧段」完全等价——pull **不拒绝、不 410**，落在快照点前的
`since` 照旧返回快照点之后的缩水页。差别在**空库新设备**：retention 删掉
的段对新设备是真丢数据（没有本地事实源可补），快照恰好补洞——客户端
bootstrap 时先 GET 快照（404 则照旧从空拉），命中则装快照、从快照 seq 起
增量 pull。老设备零改动。显式 410 引导留作后续增强（当前宽容口径下无
正确性必要）。

**触发时机**（客户端 engine，第一版保守口径）：① push ack 后
`head_seq − last_snapshot_seq > 1000` → 打包上传（防频繁重打包）；② pull
时落后且本地无对应条目基数大（新设备/空库）→ 先拉快照。判定已落
（2026-10-07）：阈值常量 `sync::snapshot::UPLOAD_THRESHOLD_OPS`（=1000，
CLI/桌面不暴露）+ `engine::library_snapshot_needed(threshold)`（travel 恒
false；基线 = 迁移 018 的 `sync_state.last_snapshot_seq`，上传/装包成功
记账，MAX 语义只进不退）；判定挂进 run_cycle 尾部与 ② 的 bootstrap
调用（游标为空才试）已随装配层批次接线（2026-10-07）。压缩后组版本号
显示不回退：`GET /sync/status` 的 head 按 `max(oplog max seq, 快照 seq)`
（2026-10-10，§5.5「单调版本号」硬要求——oplog 清空不能让设置页的组
最新版本号从 1001 跳回 0）。

**失败面**：快照上传失败不阻断同步周期（尽力而为旁路，与捕获同语义）；
travel 激活期间上传直接报错拒绝、装包整体跳过（与 pull 同闸，退 travel
后下次 bootstrap 照试——游标未动）。快照下载/解封失败 fail-closed 报错
（与单条 `SyncItemSnapshot::open` 同口径——key 不对或被篡改不许静默降级
为全量重放，因为重放区间可能已被压缩删除）；装包回调失败游标不动
（fail-closed 保住全量重放路径，不留半装状态）。服务器存储放大系数 =
1 份快照 ≈ oplog 视图充分集（GC 后 ≈ 当前库密文总量），个人库量级
（几 MB）可接受。

**测试锚点**（实现批次的验收口径）：

- 零知识核查同样适用于快照 BLOB（`capture.rs` 测试口径平移）——已落
  （`snapshot.rs::library_snapshot_bytes_never_leak_entry_plaintext` 与
  错 key/篡改/截断 fail-closed 回归）。
- 快照起步 + 点后增量 == 全量重放的最终收敛等价性（双真 TCP 设备，一方
  走快照路径）——已落（2026-10-10，`sync_two_device_e2e` 第 5 例：
  A 推满 1001 ops 越过阈值触发真实上传路径，B 首轮 pulled==0 且物化
  1001 条、水位落在覆盖位点、点后增量照常续拉；core 内存 remote 等价
  性测试互补）。
- 404 → 全量重放回退（初稿「410 重对齐」随 retention 合流修订取消）——
  引擎级已落（`install_without_snapshot_keeps_full_replay_path`）。
- 并发 PUT 快照（后到覆盖前者，head 单调）——已落（2026-10-10：
  `PUT /sync/snapshot` 的 upsert 带 `excluded.seq >= 现存 seq` 条件，
  落后水位 409 拒绝且不附带压缩——否则「快照回退旧 seq + 覆盖区间
  ops 已删」= bootstrap 数据洞；同 seq 重打包幂等放行；两测：
  `snapshot_stale_put_rejected_and_head_monotonic` 与
  `snapshot_concurrent_puts_head_monotonic`）。
- 压缩后老设备增量拉取不受影响——server 端点测试（重传压缩与压缩后
  续拉）+ engine 快照点后续拉增量已落；跨端真 TCP 回归已随收敛等价性
  一并补（2026-10-10，`sync_two_device_e2e` 第 5 例覆盖点后增量）。

## 6. 设备生命周期

- **注册**：生成 X25519 对（DR-1）→ SRP 登录 → `POST /sync/devices`（公钥 +
  设备名）。新设备此时**还读不到 group key**——处于「待授权」。
- **自举**（2026-09 阶段 3c 补）：全新服务器上不存在「既有设备」可代为
  授权——第一台设备 join 时若 `GET /sync/group-keys` 为空，本机生成
  group key 并自封信封上传（`bootstrap_group_if_empty`）。令牌持有者
  本来就能读全部密文，自建组不放大信任面。已知边界：两台设备在彼此
  可见前先后见到空组会各自建组，重复一侧 leave 重走即可。
- **授权**：任一既有设备拆出 group key，为新设备包信封并上传（桌面给设备管理
  页一行确认；`persona sync authorize <id>`（CLI）或桌面设备管理页）。未授权设备 pull 不到
  group key，也解不开任何条目——fail-closed。
- **吊销**：设备管理页/CLI 删除该设备：服务器删其公钥与信封，级联删除
  同名 SRP 登记并**即刻吊销**其已签发的短期令牌与未决握手（2026-09 吊销
  闭环——被吊销设备无法用既有凭证继续认证/推送，而非等 TTL 自然过期）。
  前向边界见 DR-3（诚实提示文案照 THREAT_MODEL 风格；历史密文由
  「轮换组密钥」闭环）。
- **恢复**：设备丢失 = 在别处吊销它 + 本机重新走注册授权。主密码不参与设备
  密钥的恢复（无托管原则一致）。

## 7. 冲突解决（操作序）

pull 应用顺序：按 (lamport, device_id) 降序入库；同 item 遇到 lamport 相等但
device 不同的第二条 → 降级为冲突副本（`conflict_of` 指向主位），UI 展示双版本。
合并动作 = 用户在副本上选择字段后「采纳」，产生新 lamport 的 put。**不丢数据、
不静默覆盖**是底线；全自动合并明确不做（§1 非目标）。

## 8. 与既有系统的边界

| 既有资产                                                             | 关系                                                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 备份链（`/api/v1/backups`、PERSENC1）                                | **不动**。备份是整库快照，同步是凭据级增量；token 共存（DR-2）。恢复整库备份后，本机以 Lamport 重新对齐（备份点之后的远端 oplog 重放）                                                                                                                                                     |
| `change_history`                                                     | 本地审计，含明文元数据，**不上同步通道**；oplog 是独立写入（§5 捕获点）                                                                                                                                                                                                                    |
| 审计事件上报（WireEvent）                                            | 元数据级、本来就不含载荷，与同步无耦合，各走各的                                                                                                                                                                                                                                           |
| **Travel Mode**                                                      | **同步在 travel 激活期间必须整体暂停（push 与 pull 双停）**：enter 事务的批量删除若进 oplog，会把 tombstone 推到其他设备毁库；pull 则可能把被移出身份写回主库，直接违反「主库零痕迹」。exit 恢复后需手动/提示恢复同步。此交互列入 §12 首位开放问题，阶段 2 实现时落地为 push/pull 的前置闸 |
| 桌面 keyring service 集合（`persona-biometric`/`persona-sync` 起步） | 从「双 service」演进为**四 service 并列**：新增 `persona-device`（DR-1）、再增 `persona-biometric-wrap`（2026-09-26 硬件绑定包裹层，`token_store.rs` 常量；见 THREAT_MODEL「Biometric Unlock」）——语义同款：真值在 keyring，库里只留占位                                                   |

## 9. 中转三形态（S3）

同步语义只有一份——§5 的 oplog push/pull + 库级快照压缩，客户端视角
无「哪种服务器」之分；形态只决定**同一协议由谁跑、跑在哪**：

| 形态           | 运行体                                                              | 客户端 base_url               | 定位     |
| -------------- | ------------------------------------------------------------------- | ----------------------------- | -------- |
| 官方托管       | persona 官方部署的 `persona-server`（同一二进制/镜像）              | `https://sync.persona.app` 类 | 默认路径 |
| 自建 relay     | 用户自部署 `persona-server`（compose/cargo，`SELF_HOST_SERVER.md`） | 用户自己的 host               | 隐私优先 |
| 局域网自建中转 | 同一 `persona-server` 绑到现场设备的局域网地址                      | `http://局域网IP:port`        | 零外网   |

三形态共用**同一客户端协议**（core `SyncRemote` 的 wire 语义：
`PUT/GET /api/v1/sync/snapshot`、`POST/GET /api/v1/sync/oplog`、
`GET /api/v1/sync/status`、设备信封分发端点），三形态是**同一 `persona-server`
二进制的三种部署**，不复刻三份实现；局域网自建中转只是它绑定在现场设备上。

**验收口径**：三形态一致性测试——同一份 core 集成场景（push/pull/
收敛/快照 bootstrap）对三种 transport 各跑一遍，行为断言完全一致。
差异只允许出现在「传输错误」映射（LAN 断连的错误形状）与配额默认值。

## 10. 服务端可见面与威胁模型登记骨架

`THREAT_MODEL.md`「E2EE 同步中继」章已按本骨架写实（2026-09，阶段 2 批 1–4
落地）。骨架存档：

- **信任根**：主密码 + 设备私钥（§2）。
- **服务端定位与可见面**：纯中继；可见 = 密文、item UUID、kind、lamport、
  时间戳、设备公钥、信封（含尺寸侧信道——诚实登记：条目大小可被服务器观察）。
- **不宣称**：防服务器篡改/回滚/扣留（与备份保管同款）；设备移除的前向安全
  （DR-3）；防恶意服务器无限灌 oplog（配额缓解，不根除）。
- **设备被攻破的爆炸半径**：该设备私钥 → group key → **全部同步数据**（与
  「本机被攻破 = 本库全失」同级，不因同步而放大额外资产——每台设备本来就能
  解全库）。

## 11. 实施阶段映射

| 阶段      | 内容                                                                                                                              | 验收要点                                                                                                       | 威胁模型登记                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------- | --------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0（本文） | 设计稿                                                                                                                            | 四决策定稿 + 用户确认                                                                                          | 骨架（§9）                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| 1         | SRP 设备认证：实化 `RemoteAuthProvider`、server 存 verifier（非密码哈希）、SRP 会话换短期 token、与 TOKENS Bearer 共存、锁户 5 次 | RFC 5054 测试向量回归；备份链回归（token 共存不打断）；跨端（CLI↔server）握手集成测试                         | **全流程已落地 2026-09**：服务端 `server/src/api/auth.rs` + 客户端 `core/src/auth/remote_http.rs`（feature `remote-auth`；mock trait 留作 UI seam，真实客户端为独立类型，见 REMOTE_AUTH「Real implementation」）；跨端集成测试 `http_provider_full_round_trip_over_real_tcp`（真 TCP 全流程 + SRP token 过 require_bearer）；THREAT_MODEL「SRP 设备认证端点」章                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 2         | E2EE sync 核心：device envelope（DR-1 格式）、group key 层级、oplog push/pull、LWW+冲突双版本、travel 闸                          | 服务端只见密文的断言测试；断网/重放/乱序容错；换主密码后同步零影响；两端收敛测试（含双端离线编辑冲突保双版本） | **核心已落地 2026-09（批 1–4）**：密码层 `core/src/sync/{keys,envelope}.rs`（group key/设备密钥对/`persona-dev-env-1` 信封）、oplog + LWW/冲突双版本 `core/src/sync/oplog.rs`（DR-4；`conflict_of` 偏差——冲突区由 `item_view` 从 op 集合推导，不落快照列，append-only 免维护）、本地同步存储 `core/src/storage/sync_repository.rs`（014 迁移：oplog/push 队列/游标/时钟）、服务端中继 `server/src/api/sync.rs` + 0004 迁移（设备/信封/oplog 表，`/api/v1/sync/*`）、客户端引擎 `core/src/sync/engine.rs`（push/pull 周期 + Lamport 时钟 + travel 闸）与 `sync/remote.rs`（HTTP wire，cfg `remote-auth`）。验收对应：服务端只见密文（`server_stores_only_ciphertext`）；重放幂等（op_id 双端去重 + INSERT OR IGNORE）；乱序容错（LWW 全序回放顺序无关，`batch_is_order_independent`）；换主密码零影响（引擎全链路无主密码参数，状态全在库，重建实例续用——收敛测试内构造性证明）；两端收敛（`two_devices_converge_over_real_tcp_conflict_keeps_both_versions`：真 TCP，双端同 lamport 离线编辑 → 收敛同一主位 + 双版本密文都在）；travel 闸（`travel_gate_stops_push_and_pull_both`）。THREAT_MODEL「E2EE 同步中继」章 |
| 3         | 端到端接线：desktop 设备管理页 + 冲突裁决 UI + `STORAGE_AND_SYNC.md`「当前没有凭据级实时同步」整节重写                            | 双设备真机同步演示脚本；吊销流程 UI 走查；文档与实现一致                                                       | **已落地 2026-09（3a–3d）**：桌面同步面板与设备管理/授权/吊销（`SettingsModal` 同步节）、冲突裁决弹窗 `SyncConflictsModal`（琥珀横幅+双版本采纳）、`STORAGE_AND_SYNC.md` 重写（双设备演示走查+轮换组密钥+已知边界）、组密钥轮换 `SyncSession::rotate_group_key`（3d，`core/src/sync/runtime.rs`）；复查 §9 清单与实现相符                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| 4         | Connect endpoint：本机 127.0.0.1 HTTP API + scope token（形态 A），默认关闭 fail-closed                                           | 越权/越 scope 拒绝测试；默认关闭断言                                                                           | **已落地 2026-09**：`connect-server/`（axum 内嵌宿主、127.0.0.1 硬绑、Host 白名单防 DNS rebinding→421、scope token 明文只显示一次）+ `persona connect token create/serve`；THREAT_MODEL「Connect 本机自动化端点」章                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

规模预估：10–12 个会话量级，每阶段独立 PR。

## 12. 开放问题

1. **Travel Mode × 同步**（§8）：暂停是够用的答案吗？enter 前是否强制一次
   最终 flush？多设备同时 travel 的语义（两台各自移出不同身份再恢复）？
2. **安全轮换**——**v1 已落地**（2026-09 阶段 3d）：`SyncSession::rotate_group_key`
   （换信封 + 全量重包，§12 语义的字面实现）+ 桌面「轮换组密钥」入口。
   诚实边界已登记于 DR-3 与用户文档：窗口内未推送改动、未裁决冲突副本清出
   视图。**并发轮换已收口**（2026-09-24）：`POST /sync/group-key/rotate-begin`
   以 epoch 乐观锁为「写信封族 + 全量重包」抢占互斥——CAS 命中（epoch ==
   if_epoch）则 epoch +1 并获得写信封窗口，未命中返回 409（客户端映射
   `PersonaError::ConcurrentConflict`，desktop 错误码 `CONCURRENT_CONFLICT`），
   后到者未写信封未重包、干净中止，重读状态后重试即可。epoch 随
   GroupKeysResponse 下发（serde default 0 兼容老服务器——从未轮换语义
   一致，最多多一次误报 409 后重读，方向安全）。**只防诚实客户端的意外
   并发，不防恶意绕过 begin 直接写信封**（写入真实性属开放问题 6 远期
   边界）。**崩溃续跑已钉住**（2026-09-24）：begin 后崩溃留下的信封
   混合态，重试即重跑——残留信封被重试轮新信封 upsert 覆盖（信封行
   不膨胀）、epoch 累计各轮 begin、全组收敛可解（真 TCP 集成测试
   `crashed_mid_rotation_retry_rewrites_envelopes_and_converges` 锁定；
   崩溃轮若已重包一半，重试轮重包以主库为准、LWW 自然成为新主位）。
   **开放问题 2 至此全部收口。**
3. **oplog 增长与墓碑保留策略**——**客户端半边已落地**（2026-09-24）：
   `SyncSession::gc_oplog`（每个同步周期尾部自动运行）按安全谓词清理已消费
   的历史：保护集 = push 未 ack 的 op（推数窗口）、未裁决冲突副本、主位 put；
   可清集 = acked 的旧版本 + ack 且超过 tombstone 保留窗口（默认 30 天，
   `default_tombstone_retention`；timestamp 缺失保守不清）的主位墓碑。裁决
   采纳以更大 lamport 重新入账，败方自动落出副本集、无需 GC 特判；被清 op
   在游标重置重拉时按 op*id 幂等重建，视图不变（谓词矩阵见 runtime 测试）。
   ——**server 半边同日落地**（2026-09-24）：
   `PERSONA_SERVER_OPS_RETENTION_DAYS` / `PERSONA_SERVER_EVENTS_RETENTION_DAYS`
   （0 = 不清理，默认保持纯中继现状；push/ingest 写路径滚动执行，
   `persona*{sync_ops,events}\_pruned_total` 计数）。oplog 窗口语义 =
   放弃向「离线超过窗口」的设备补发历史的责任：游标重置重拉拿到缩水
   子集（LWW 对子集仍收敛），缺失部分靠各端本地事实源 + 重推幂等重建
   （INSERT OR IGNORE 原样回填）补齐——**窗口须 ≥ 最慢设备的离线周期**；
   events 窗口按部署方 SIEM 摘取周期定。**开放问题 3 至此两端收口**，
   剩余为运维参数调优而非机制缺口。
4. **附件同步**：v2 议题——文件体走 oplog（信封化分块）还是保持备份通道，等
   v1 落地后按真实需求定。
5. **OPAQUE 升级路径**（DR-2）：`opaque-ke` 4.x/RFC 9807 成熟度已足够，若同步
   上线后出现 verifier 泄露场景的真实担忧，按 seam 迁移。
6. **设备私钥签名 oplog**（防服务器伪造/回滚历史）：需要 Ed25519 第二密钥，
   远期随「安全轮换」一并评估。
