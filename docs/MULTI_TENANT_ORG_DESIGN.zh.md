# 多人多租户、组织与企业级 Admin 后台设计稿（阶段 0）

> [English](https://github.com/cuihairu/persona/blob/main/docs/MULTI_TENANT_ORG_DESIGN.md) | **中文**

> 状态：**设计稿（阶段 0 — 规划中，2026-12-18）**。本文正式替代此前「多用户保险库出界」的旧口径，将 Persona 服务端与客户端演进为对标 Vaultwarden 的多租户架构，支持家庭 / 团队 / 公司组织、集合权限（RBAC）以及**独立目录 `admin/` 的企业级管理后台**。
>
> 相关文档：[`BOUNDARY.md`](https://github.com/cuihairu/persona/blob/main/BOUNDARY.md)、[`SELF_HOST_SERVER.zh.md`](./SELF_HOST_SERVER.zh.md)、[`E2EE_SYNC_DESIGN.zh.md`](./E2EE_SYNC_DESIGN.zh.md)、[`KEY_HIERARCHY.zh.md`](./KEY_HIERARCHY.zh.md)、[`FEATURE_GAP_ANALYSIS.zh.md`](https://github.com/cuihairu/persona/blob/main/docs/FEATURE_GAP_ANALYSIS.zh.md)。

## 1. 目标与定位

1. **守住本地优先与零知识底线**：单人纯本地模式保持零服务端依赖可用；多人多租户与组织能力作为服务端轨道的显式启用能力。
2. **真正的多租户隔离**：多个独立用户、家庭或公司可安全共享同一套 `persona-server` 实例，不串库、不串游标、不串备份。
3. **对标 Vaultwarden 的组织与协作**：支持 `family`（家庭）、`team`（团队）、`enterprise`（公司）组织、Collections（集合）、部门 Groups（分组）、RBAC 角色、集合细粒度权限（`read_only`、`hide_passwords`、`manage`）、组织策略与组织审计日志，同时保持端到端零知识加密。
4. **独立目录 `admin/` 的企业级管理后台**：在仓内**独立目录 `admin/`** 实现完整的管理后台（与 `server/` 的 `/sync` 数据面、`desktop/` 的个人保险库界面物理分离），面向企业级规模（SSO/OIDC 管理员认证、RBAC、SIEM 审计导出、租户配额、SCIM 目录同步、合规报表）。

## 2. 决策记录

### DR-1 多租户数据隔离（前置地基）

现状（`0004_sync.sql`、`0002_create_backups.sql`）中，`sync_devices`、`sync_group_keys`、`sync_oplog`、`sync_snapshot`、`backups` 均为全局单租户表。

- **Vault 作用域化**：所有同步与备份记录按 `(vault_type, vault_id)` 隔离，其中 `vault_type ∈ {'personal', 'org'}`，`vault_id` 对应 `account_id`（个人库）或 `org_id`（组织库）。
- **游标隔离**：`sync_oplog` 增量拉取与 `sync_status` 严格在 `(vault_type, vault_id)` 范围内计算 `head_seq`。
- **归属权门禁**：所有 `/api/v1/sync/*` 与 `/api/v1/backups/*` 请求必须经 `require_account_bearer`（或作用域化的设备/会话令牌）校验对目标 `(vault_type, vault_id)` 的归属或成员权限。
- **Relay 兼容**：`persona-relay` 保持纯密文中继定位，按作用域令牌/上下文隔离转发，不接触明文。

#### 旧数据迁移约束（待实施）

旧版同步组、密钥信封和备份缺少可靠的账号归属。升级时先生成只读清单，列出设备、快照、操作数量和备份校验值。设备名与注册顺序都不能证明归属。单租户部署继续使用原路径，启用多租户前由部署管理员明确确认旧同步组对应的目标库，未归属的数据不得通过多租户接口读取。

- 以完整同步组为单位迁移，保留原操作顺序、快照水位和设备密钥信封。备份需独立核对文件与归属，旧令牌不能直接取得新库权限。
- 按库限定设备唯一键、操作去重键、游标、快照和备份去重查询。在同一事务内记录映射和迁移结果，重试不得重复导入。切换前冻结旧写入，逐库核对数量与摘要，失败时保留原库。
- 验收覆盖两个库使用相同设备名与操作 ID、跨库游标、已移除成员、猜测备份 ID、迁移中断重试和未映射数据不可见。

### DR-2 零知识组织密钥层级

复用 Persona 现有的 X25519 信封原语（`core/src/sync/envelope.rs` 中的 `persona-dev-env-1`）：

- **账号级非对称密钥对**：每个 `account` 拥有一对 X25519 密钥，公钥存服务端 `accounts.public_key`，私钥由用户个人主密钥加密后存于个人库与已授权设备——**服务端永不接触私钥**。
- **组织密钥（`org_key` + `epoch`）**：每个组织创建时生成 256-bit 对称 `org_key`，带递增 `epoch` 版本号（初始为 `1`）。
- **两步成员入组确认（防服务端篡改公钥）**：
  1. **邀请与接受（`invited` → `accepted`）**：Owner/Admin 发起邀请；受邀人接受并确认/提交自己的 `accounts.public_key`（及指纹）。
  2. **确认与封装（`accepted` → `confirmed`）**：Owner/Admin 核验指纹（带外核对或经可信目录/OIDC 声明）后，用受邀人公钥将当前 `org_key` 封装为信封写入 `org_members.key_envelope`。
- **成员移除与前向安全**：移除/吊销成员时触发 `org_key` 轮换（`epoch + 1`），仅对剩余 `confirmed` 成员重新封装新密钥信封。

### DR-3 组织、集合、分组与 RBAC 模型

对齐 Vaultwarden 的 **Organization → Collection → Group/Member** 三层协作模型：

| 概念                | 用途                                                        | 说明                                                                                                     |
| ------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `organizations`     | 租户/组织实体（`family`、`team`、`enterprise`）             | 含 `tier`、`status`（`active`/`suspended`）、`seats_limit`、`collections_limit`、`storage_quota_bytes`   |
| `org_members`       | 成员与角色（`owner`、`admin`、`manager`、`user`、`custom`） | 存 `status`（`invited`/`accepted`/`confirmed`/`revoked`）、`key_envelope`、`epoch` 与自定义权限掩码/JSON |
| `collections`       | 组织内共享凭据集合                                          | 归属 `org_id`；元数据密文或 `org_key` 封装名称                                                           |
| `org_groups`        | 企业部门/小组（如 `engineering`、`finance`）                | 企业级批量授权单元，避免逐人分配集合权限                                                                 |
| `collection_access` | 成员或分组对集合的访问授权                                  | `permission ∈ {'read_only', 'hide_passwords', 'manage'}`                                                 |
| `org_policies`      | 组织级安全策略                                              | `require_passkey_or_2fa`、`disable_personal_export`、`min_password_strength`、`session_timeout_mins`     |
| `org_events`        | 组织级审计事件流                                            | 成员邀请/确认/吊销、角色变更、集合授权变更、密钥轮换、策略修改                                           |

- **与 `core/src/authz.rs` 衔接**：`hide_passwords`（允许填充但禁止查看/复制明文）可直接映射到 Persona 现有的 `AuthzAction::RevealSecret` / `CopySecret` 拒绝与 `Autofill` 放行。

### DR-4 独立目录 `admin/` 的企业级管理后台

`admin/` 作为仓库顶层**独立目录**存在（与 `server/` 和 `desktop/` 分离）：

- **为何独立目录**：
  1. **安全与 CSP 隔离**：管理后台拥有更严格的 CSP、独立的管理员会话生命周期，与用户端同步接口零打包耦合。
  2. **企业级扩展能力**：可独立承载大规模数据表格、多租户配额监控、SIEM 审计检索与导出、SCIM/OIDC 目录诊断、批量租户/用户治理，不膨胀 `server` 二进制或 `desktop` 客户端。
- **架构形态**：
  - 前端工程：`admin/`（React + TypeScript + Vite，纳入 pnpm workspace 的 `persona-admin`），对接 `server/` 暴露的 `/api/v1/admin/*` 与 `/api/v1/orgs/*` 管理接口。
  - 认证与加固：支持实例级 `ADMIN_TOKEN`（初始化/应急）与企业 OIDC/Passkey Super-Admin SSO；高危操作（冻结租户、强制登出、修改注册策略）强制二次重认证并全量写入管理审计日志。
- **企业级功能面**：
  1. **实例与租户总览**：活跃账号数、各等级组织分布、存储/备份/oplog 用量与配额告警。
  2. **组织与配额治理**：创建/冻结/注销组织，调整席位、集合数与存储配额，查看组织密钥轮换 `epoch` 与健康度。
  3. **用户与目录治理**：用户检索、注册策略控制（开放注册 / 仅邀请 / 域名白名单）、冻结/解锁/强制踢下线、SCIM/OIDC 目录同步状态。
  4. **安全与合规中心**：全实例与分组织审计日志检索（`org_events` + `audit_events`）、JSON/CSV/SIEM 导出、`login_watch` 异地/异常登录台账、策略合规矩阵。
  5. **系统与通知配置**：保留窗口（`ops`/`events`/`backups`）、SMTP / Herald 通知通道测试、服务端运行诊断。

### DR-5 多数据库后端支持（PostgreSQL / MySQL / SQLite）

为支撑企业级多租户高并发部署并兼顾轻量自托管，`persona-server`（及 `persona-relay`）需同时支持 **PostgreSQL**、**MySQL** 与 **SQLite**：

- **客户端与服务端边界**：`core` / `desktop` / `cli` / `mobile` 本地库继续**仅使用 SQLite**（守住零外部依赖的本地优先体验）。
- **服务端存储抽象**：
  - `server` 启用 `sqlx` 的 `postgres`、`mysql`、`sqlite` 后端（支持按 Cargo feature 裁剪，官方发布默认全开）。
  - 将 `server/src/state.rs` 及各 API handler 中直接绑死的 `SqlitePool` 抽离为 `ServerDb` / `DbPool` 抽象层（`Sqlite` | `Postgres` | `MySQL`）与 Repository 接口。
  - 按引擎拆分迁移目录（`server/migrations/sqlite/`、`server/migrations/postgres/`、`server/migrations/mysql/`），使用各引擎原生最优 DDL（如 `BYTEA`/`LONGBLOB`/`BLOB`、自增主键、时间戳类型）与幂等语法（`ON CONFLICT DO NOTHING` vs. `INSERT IGNORE`）。
- **配置兼容**：新增 `PERSONA_SERVER_DB_URL`（支持 `sqlite://`、`postgres://`、`mysql://` 及连接池大小/超时配置），同时向下兼容既有 `PERSONA_SERVER_DB`（作为 SQLite 路径别名）。

### DR-6 组织协助重置成员密码（Account Recovery Escrow）

对标 Vaultwarden 的组织协助重置密码机制：

- **自愿密钥托管**：当组织策略开启 `org_policies.allow_org_password_reset` 且成员主动加入托管时，成员端用 `org_key`（或组织公钥）加密自己的个人恢复/对称密钥，写入 `org_members.reset_password_key`。
- **执行与审计**：具备 `manage_users` 权限的 `owner`/`admin` 可发起密码重置并解封 `reset_password_key` 交还成员（不丢失历史个人数据）；每次托管与重置均强制落 `org_events` 审计并发送安全通知。

### DR-7 临时加密分享（Send）

对标 Bitwarden/Vaultwarden Send：

- **零知识分享链接**：客户端生成随机 256-bit `send_key` 本地加密文本或文件；`send_key` 仅放在 URL `#fragment` 中，**永不上传服务端**。
- **服务端模型（`sends`）**：存储 `id`、`account_id`、`type`（`text` | `file`）、`ciphertext`、`file_path`、`size_bytes`、`password_hash`（可选 Argon2id 访问口令）、`max_access_count`、`access_count`、`expires_at`、`deletion_date`、`disabled`。
- **端点与清理**：`/api/v1/sends/*` 鉴权 CRUD、`/api/v1/sends/access/{id}` 匿名/口令访问端点，以及后台定时清理过期 Send 与孤儿文件。

### DR-8 紧急访问（Emergency Access）

对标 Vaultwarden 紧急联系人机制：

- **状态机**：`Invited` → `Accepted` → `Confirmed` → `Initiated` → `RecoveryApproved`（等待期内授权人可 `Rejected` 拒绝）。
- **模式与信封托管**：支持 `view`（只读查看）与 `takeover`（接管并重置主密码）。进入 `Confirmed` 时，授权人用受托人的 `accounts.public_key` 封装个人密钥信封（`emergency_access.key_envelope`）。
- **等待期门禁**：可配 `wait_time_days`（默认 7 天）；触发 `Initiated` 立即通过 SMTP/Herald 告警，等待期满未拒绝（或授权人主动批准）后才释放 `key_envelope`。

### DR-9 实时同步推送（WebSocket Hub 与移动推送）

- **WebSocket 通道（`/api/v1/notifications/hub`）**：经短期 ticket 或账号 Bearer 鉴权，自动订阅所属 `account_id` 及全部 `confirmed` 状态的 `org_id` 频道。
- **推送事件**：`SyncVaultUpdate`（个人/组织 `head_seq` 推进）、`OrgMemberChanged`（角色/集合/踢出变更）、`SessionRevoked`（即时锁屏/踢下线）、`EmergencyAccessInitiated`。
- **移动端推送中继**：预留 APNs/FCM 唤醒钩子（载荷仅含变更类型，绝不含明文与凭据信息）。

### DR-10 服务端多样化 2FA 与 SMTP 邮件流

- **2FA 扩展**：在现有 Passkey + SRP + 恢复码 + Number Matching 基础上，补充服务端 **TOTP 2FA**、**Email 验证码 2FA**、**YubiKey OTP** 与 **Duo Security**（支持组织级强制策略）。
- **SMTP 邮件服务（`PERSONA_SMTP_*`）**：支持 TLS、认证与发信限流，承载邮箱验证、组织/紧急访问邀请、Email 2FA 验证码及安全告警；基于零知识卫生原则，默认不提供明文主密码提示。

### DR-11 组织独立附件、回收站同步、组织机器 API 与图标隐私代理

- **组织独立附件（`/api/v1/orgs/{org_id}/attachments/*`）**：共享条目附件经 `org_key`/per-item key 加密后独立上传下载，计入 `organizations.storage_quota_bytes` 配额。
- **回收站软删同步**：为 `sync_oplog` 与 `core` 条目补充 `deleted_at` 软删与恢复/彻底清除语义，并受集合 `manage` 权限约束。
- **组织机器 API（`org_api_keys`）**：提供组织级 `client_id` + `client_secret`（Argon2id 哈希存储），供外部自动化脚本管理成员、分组与集合。
- **Favicon 隐私代理（`/api/v1/icons/{domain}/icon.png`）**：带缓存与严格 SSRF/内网 IP 拦截的图标代理，避免客户端直连目标网站泄露访问行为。
- **Web Vault 口径说明**：面向普通用户的网页端保险库（`todo.md` `WEB-VAULT-000`）仍独立于 `admin/` 企业后台单独评估。

## 3. 分阶段实施路线

| 阶段        | 范围                                          | 核心交付物                                                                                                                                                                              |
| ----------- | --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Phase 1** | 多数据库抽象与多租户隔离（`server` + `core`） | `ServerDb` 抽象 + PG/MySQL/SQLite 三套迁移；`sync_*` 与 `backups` 增加 `(vault_type, vault_id)` 隔离；`accounts.public_key`；跨租户与三库集成测试                                       |
| **Phase 2** | Organizations 核心后端（`server` + `core`）   | `organizations`、`org_members`（含 `reset_password_key`）、`collections`、`org_groups`、`collection_access`、`org_policies`、`org_events`、组织附件、回收站同步与 `/api/v1/orgs/*` 接口 |
| **Phase 3** | 企业级 `admin/` 独立后台 + `/api/v1/admin/*`  | `server` 端 `/api/v1/admin/*` 接口 + 独立 `admin/` 工程（总览、组织/用户/配额/策略/审计/诊断）                                                                                          |
| **Phase 4** | 协作生态、实时推送与企业 IAM                  | Send（`DR-7`）、Emergency Access（`DR-8`）、WebSocket Hub（`DR-9`）、服务端 2FA 与 SMTP（`DR-10`）、组织机器 API 与图标代理（`DR-11`）、客户端集成、SCIM/SSO                            |
