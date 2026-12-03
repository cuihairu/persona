# 同库跨进程会话契约

> [English](/design/session-contract) | **中文**

一句话定位：本文是 [跨进程会话与授权中心](./session-center) Phase 1 的**裁决文档**——它回答四个
此前悬而未决的问题：密钥由谁持有、受限动作在哪里执行、共享层到底共享什么、桌面退出算不算锁定。
文中每条裁决都是 normative 的：`V1-SESSION-003/004/005`（核心实现）与
`V1-SESSION-010/011/012`（CLI / Bridge / SSH Agent 接线）按本文验收。

**范围**：同库（同一 vault 文件）的桌面、CLI、Bridge（NMH host）、内嵌 SSH Agent、
Connect 监听五个入口。**不做**：不新增进程、不做 C/S、不跨进程传输密钥材料
（依据 [LOCAL_SERVICE](https://github.com/cuihairu/persona/blob/main/docs/LOCAL_SERVICE.md) 无 daemon 取向与会话中心"明确不做"）。

## 裁决一：密钥持有——每进程自取自持，永不转移

| 入口            | 密钥材料来源                                      | 持有形态                                                        |
| --------------- | ------------------------------------------------- | --------------------------------------------------------------- |
| 桌面            | 用户输入主密码 / 生物识别                         | 进程内存（解锁起，锁定止）                                      |
| CLI             | 启动环境变量 `PERSONA_MASTER_PASSWORD` 或交互提示 | 进程内存；one-shot 进程即取即弃，长驻进程（agent 模式）持至锁定 |
| Bridge NMH host | Chrome spawn 时继承的注入环境变量                 | 每个 per-message 子进程各自内存持有                             |
| SSH Agent       | 自身 `authenticate`（env / 提示）                 | 进程内存                                                        |
| Connect         | 无（复用宿主进程，桌面内嵌）                      | —                                                               |

**裁决**：密钥材料**只在获取它的那个进程内存里存在**，任何进程不得把密钥材料交给另一个进程；
跨进程共享的只有会话元数据（见裁决三）。这不是临时妥协而是架构不变量——两份密钥材料意味着
第二套解锁态，锁定语义就再也收敛不了。现状中 CLI / Bridge 的 env 注入**符合**本裁决
（env 是"自取"的一种形态）；桌面解锁**不会**因此让 CLI 解锁——那需要传输密钥材料，被本裁决禁止。

**推论（也是 A1 修订的根据）**：桌面解锁对 CLI 的作用是**协调性的，不是能力性的**——
它不能把 CLI 从"没有密钥"变成"有密钥"；它只能决定"仍持有密钥的进程现在允许用吗"。

## 裁决二：受限动作执行位置——Phase 1 全部本地执行

Phase 1 内所有受保护动作（读/写/签名/揭示）**在持有密钥材料的进程本地执行**，逐请求过
共享会话裁决 + `ensure_authorized` 门禁（[Principal 与 Action](./principal-action) 体系）。
不存在"CLI 请求桌面代为解密"的路径——那属于 Phase 2 的桌面 hub 委托
（socket + grant + `authz::authorize`），其启动条件不变：Phase 1 跑稳，且"多客户端同时需要
密钥材料"被确认为真需求。本文不预支 Phase 2。

## 裁决三：共享层=会话元数据单行，逐请求重读

新增 `vault_sessions` 表（每 vault 一行；迁移与实现归 `V1-SESSION-003`）：

```sql
CREATE TABLE vault_sessions (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  unlock_epoch INTEGER NOT NULL DEFAULT 0,  -- 每次状态跃迁 +1（解锁、从活跃转锁）；已锁再锁不递增
  locked INTEGER NOT NULL DEFAULT 1,        -- 0=活跃 1=已锁
  armed_at TEXT,                            -- 最近一次武装时刻（RFC3339，绝对截止的锚点）
  absolute_timeout_secs INTEGER NOT NULL DEFAULT 3600, -- 武装时从设置复制的绝对上限
  identity_id TEXT,                         -- 活动身份的可观测副本（语义归 002/006）
  armed_by TEXT,                            -- desktop|cli|bridge|agent
  updated_at TEXT NOT NULL
);
```

**分工（解决"两套计时器"的根）**：

- **本地**：进程内空闲短窗（`is_unlocked()` 的 `auto_lock_timeout`）只管本进程 UX；
  活动时间**不写入共享行**——一个进程的活动不延长另一个闲置进程的命，这是更安全的方向。
- **共享**：`locked`、`unlock_epoch`、`armed_at + absolute_timeout_secs` 的绝对截止、
  `identity_id`。锁定与绝对截止对**所有进程**即时生效；绝对截止由每个进程本地按时钟自判
  （武装者退出后其余进程到点各自过期，不需要武装者活着）。
- **读法**：所有跨进程一致的判定逐请求重读此行（复用 Connect token 已验证的无缓存窗口模式），
  不引入文件监听。
- **写法**：解锁 = `epoch+1, locked=0, armed_at=now, absolute_timeout_secs=设置值, armed_by=自己`；
  锁定 = `epoch+1, locked=1`（从活跃转锁才递增；已锁再锁为幂等空操作，见 `V1-SESSION-004`）。
  并发解锁/锁定均为最后写者胜，良性——两个进程各持各的钥匙，互不冲突。
- **权威源**：活动身份的持久权威源仍是 `workspaces.active_identity_id`；
  `vault_sessions.identity_id` 是服务层切分身时**同一事务内**同步维护的会话级快照，
  仅供逐请求单行读——两处只由服务层写，不存在漂移路径（`V1-SESSION-006` 落实）。

**有效性判定（全入口统一谓词，`V1-SESSION-005` 的"同一配置同一结果"）**：

```
session_active = (locked == 0)
              AND (now − armed_at) < absolute_timeout_secs
              AND 本地短窗未过期
```

本地短窗只影响判定方进程自己；前两项来自共享行。

## 裁决四：桌面退出 ≠ 锁定

桌面进程死亡（正常退出或崩溃）**不写锁定行**：它只是不再存在。各进程按裁决三继续自判——
仍持有自身密钥材料的进程在共享行未锁、绝对截止未到时照常工作；到点各自过期。
理由：密钥从未共享，武装者消失不构成安全事件，把"退出"升格成"锁定"只会制造伪安全。
安全网是绝对截止：任何一次武装最多活 `absolute_timeout_secs`，武装者死活不影响兜底。
桌面退出使 Connect 监听与 passkey-approval socket 一并消失：Connect 请求连接拒绝（今天已如此），
审批请求 fail-closed 拒签（`V1-SESSION-013/014` 保持既有语义）。

## 裁决五：Connect 数据面不跟随活动身份

`active_identity_id` 是桌面/CLI「当前工作分身」的语义（裁决三共享行里它只是服务端写入的可观测快照）；
Connect token 的授权边界是**创建时固化的自身 scope**（identities/item_types/verbs 三维），
与共享行的活动身份零耦合。桌面切换分身对既有 token 的读面**零影响**：
不会扩大、不会缩小、也不会让 token 静默"跟随"到新身份
（A3 裁决：文档化「不跟随」，不允许无声不一致）。
`principal` 列（migration 019）只做存储绑定，不参与数据面判定。
执行测试：`core::service::tests::connect::connect_read_scope_is_independent_of_active_identity`
——x-only token 在活动身份切到另一分身后仍只能读 x 的条目，拿不到按 id 取 y 条目的路径。
切换走生产入口 `PersonaService::set_active_identity`（`V1-SESSION-009`：workspace 权威 + 共享行
同事务落定后才验证 Connect 面），断言双面已动以排除「切换根本没发生」的假绿。

## 行为矩阵（normative）

"自身来源"指该进程是否仍持有裁决一意义上的合法密钥材料。行为按行内"共享行有效"判定谓词逐请求评估。

| 入口 ↓ / 事件 →       | 桌面解锁后                                                                       | 桌面（或任一进程）锁定后                                                        | 桌面退出后                                      | 自身短窗过期后                                           |
| --------------------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | ----------------------------------------------- | -------------------------------------------------------- |
| CLI（有 env 来源）    | 行为不变；若本地短窗过期则按裁决三静默再武装（**不重新提示**），前提共享行仍活跃 | 下一受保护请求 **拒绝** `vault_locked`，**即使 env 仍在**（锁裁决以共享行为准） | 行为不变（共享行未锁则继续；绝对截止兜底）      | 共享行活跃 → 静默再武装；已锁 → 拒绝                     |
| CLI（无来源，交互态） | **保持锁定**（桌面解锁不传输密钥）；下一请求照常提示输入                         | 下一请求拒绝 `vault_locked`                                                     | 行为不变                                        | 提示输入（与今天一致）                                   |
| Bridge NMH host       | 行为不变（per-message 子进程逐请求读行）                                         | 下一消息拒绝 `vault_locked`，扩展面如实显示锁定 CTA                             | 行为不变（Chrome 与注册 host 不因桌面退出改变） | 子进程生命周期短，通常先于短窗过期；逻辑同 CLI 有 env 行 |
| SSH Agent             | 行为不变；本地短窗过期后同 CLI 静默再武装规则                                    | 下一签名请求拒绝（A2）                                                          | 行为不变；到点过期                              | 同 CLI 有 env 行                                         |
| Connect（桌面内嵌）   | 行为不变（token 鉴权本就逐请求查表）                                             | 继续返回 503（既有）                                                            | 连接拒绝（进程消失）                            | —                                                        |

**桌面自身**：锁定即清密钥上下文、会话句柄、停监控、解绑同步采集（`V1-SESSION-004` 收口到
`PersonaService::lock()`，桌面包装层不再补偿）；解锁即推进共享行。

## A1 / A2 修订文本

修订依据：[产品完成度审计](https://github.com/cuihairu/persona/blob/main/docs/review/2026-12-02-product-completion-audit.md) 第 33 行——
"实现 A1 所要求的免重复输入还需要明确由哪个进程持有密钥……**或者更新该验收条款**"。本文选择
"明确持有 + 更新条款"双做。

两句诚实的话，防评审误读：其一，对持 env 的长驻进程，本地空闲短窗**不再构成安全边界**
（env 本来就躺在进程环境里，静默再武装只是把 one-shot CLI 的既有语义对齐到长驻进程）；
它保留的价值是清状态、逼 `vault_locked` 面出现。其二，任何合法再武装都会刷新绝对截止
——持有持续来源的进程本就能无限再解锁，绝对截止真正约束的是**无持续来源**的会话
（交互解锁的桌面/CLI）。

**A1（修订后）**：桌面解锁推进共享会话（epoch + armed_at + 绝对截止）。持有自身合法来源的进程
在其本地短窗过期后，**若共享行仍活跃则静默再武装、无需重新输入主密码**；不持有来源的进程
**保持锁定**——桌面解锁不传输密钥材料。原文"CLI 的下一个请求成功，无需重新输入主密码"
仅在"CLI 持有 env 来源"分支成立，不再是无条件承诺。

**A2（修订后，较原文加强）**：任一进程锁定后，所有进程的下一受保护请求返回 `vault_locked`
——**包括仍持有 env 来源的进程**（这是本契约新增的强制力：今天 env 进程无视别处的锁定）；
桌面内 Connect 继续返回 503（既有回归项）；重复锁定安全（幂等）；重新解锁须重新推进 epoch。

**执行位置（`V1-SESSION-010`，CLI 侧已落地）**：读面在服务层单点谓词
`PersonaService::ensure_shared_session_unlocked`——逐请求重读共享行，`locked=1` 拒绝，绝对截止由
本进程按时钟自判。迁移 023 的种子行（已锁、`unlock_epoch=0`、`armed_at` 为空）是会话尚未开始的
前会话态，而非"有人设的锁"，闸门对它放行；只有被宿主武装过的行后来被锁（或越过绝对截止）才拒绝。
错误文案说 "armed by" 而非 "locked by"——行里记录的是**武装者**，不是锁的施加者。写面在统一解锁
入口：`authenticate_user` / `authenticate_with_master_key` 成功后按宿主自报的 `set_session_armer`
（`desktop`/`cli`/…）推进共享行，故每个宿主都武装，而非只桌面。CLI 的闸门放在 `new_service`
——每个受保护命令的入口、且先于读取任何密码来源，因此 A2 的"即使 env 仍在"由结构保证。
验收测试：`cli::commands::list::tests::list_refuses_a_locked_vault_even_with_env_and_releases_on_unlock`
与 `core::service::tests::session::shared_session_gate_refuses_lock_and_deadline_and_releases_on_advance`。

**Bridge 侧（`V1-SESSION-011`）**：桥宿主逐消息起短命子进程，所有触库消息汇聚于
`open_unlocked_service`（其 `new_service` 已带闸门，故锁定在读取任何密码来源前拒绝）；
`get_suggestions` 虽直读仓储（标题/用户名也是库的输出）也过同一闸门。子进程解锁时自报
`set_session_armer("bridge")`，故 `armed_by` 始终如实。`status` 是**报告**共享行状态的face，
不是受保护请求——它以未闸门构造器构建（`new_service_base`），把闸门判定本身当作答案：
行被别宿主锁定时如实返回 `locked=true`（扩展的锁定 CTA 面来自这里），且**绝不**在被锁行上
authenticate（统一入口会武装=变相解锁）；只在行活跃时才走 env 认证路径（成功即按 bridge
武装）。验收测试：`cli::commands::bridge::tests::lock::bridge_faces_follow_the_shared_session_contract`
（活跃行 status 认证并按 bridge 武装→桌面宿主锁定→status 如实 locked=true 且行仍锁、
armed_by 仍 desktop→get_suggestions/request_fill 虽持 env 仍拒→持主密码宿主重解锁→三面复原）。

**SSH Agent 侧（`V1-SESSION-012`）**：agent 在装钥匙时经统一入口认证（武装共享行，自报
`agent`），此后钥匙驻留进程内存——锁定的强制点因此是**逐签名请求**：`sign_response` 通过装钥匙
时捕获的连接逐请求调用 `ensure_shared_session_unlocked_on`（共享行永缓存外），任何宿主设的锁
让下一次签名拒绝为 SSH_AGENT_FAILURE（A2），钥匙本身不必重载；持主密码的宿主重新解锁后签名
即恢复。无审计连接＝测试钥匙路径（其后无库），与旧库无表同义放行。判定函数以裸连接形态
`PersonaService::ensure_shared_session_unlocked_on(&Database)` 暴露（服务方法委托它）。
验收测试：`agents/ssh-agent/src/tests/sign.rs::sign_refused_after_another_host_locks_and_released_on_unlock`。

## 与工单的映射

| 契约条款                                  | 实施工单                                                       | 验收锚                                                                                                                                              |
| ----------------------------------------- | -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| 裁决三（表 + epoch + 逐请求重读）         | `V1-SESSION-003`                                               | 旧库可迁移、两连接可观测推进、状态存储仅含会话元数据                                                                                                |
| 锁定收口（清上下文/停监控/解绑采集/幂等） | `V1-SESSION-004`                                               | 一次锁定全清、重复调用安全                                                                                                                          |
| 统一谓词与超时来源（含「从不」档）        | `V1-SESSION-005`                                               | 同配置同结果                                                                                                                                        |
| identity_id 语义 / Connect 是否跟随       | `V1-SESSION-002`（已裁决，见裁决五）；`V1-SESSION-009`（执行） | 切换后 Connect 行为有明文；执行测试 `connect_read_scope_is_independent_of_active_identity`                                                          |
| CLI / Bridge / Agent 执行本契约           | `V1-SESSION-010/011/012`                                       | 下一次受保护请求按 A1/A2 返回约定结果（`V1-SESSION-010` CLI 侧、`V1-SESSION-011` Bridge 侧、`V1-SESSION-012` SSH Agent 侧均已执行，见上"执行位置"） |
| 审批原语合并与桌面审批                    | `V1-SESSION-013/014`                                           | A5/S16                                                                                                                                              |

## 明确不做与开放点

- **不做**：新 daemon、C/S、跨进程密钥传输、SQLite 文件监听（会话中心"明确不做"全量继承）。
- **已裁决（原开放点，归 `V1-SESSION-002`，见裁决五）**：Connect 数据面**不跟随** `identity_id`——
  token 边界 = 创建时固化的自身 scope，切换分身对既有 token 零影响（S15 无声不一致已排除）。
- **开放点（Phase 2，条件触发）**：桌面 hub 委托执行；启动条件见裁决二。
