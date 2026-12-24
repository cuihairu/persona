> [English](https://github.com/cuihairu/persona/blob/main/docs/SELF_HOST_SERVER.md) | **中文**

# 自托管 persona-server（一键起）

`persona-server` 是可选的同步/备份中继。默认不用：桌面与 CLI 在不配置服务器时全功能本地可用（隐私红线：账号/同步默认关闭、显式开启）。

定位：**纯中继 + 密文保管**。
服务器只见密文与最小元数据（备份是 PERSENC1 整库密文，同步 oplog 是密文载荷 + item UUID/kind/lamport/时间戳/设备公钥/信封——完整可见面清单见 `E2EE_SYNC_DESIGN.md` §10）。
主密码不出设备。

> **多人多租户与企业级管理规划**：多租户隔离、对标 Vaultwarden 的家庭/团队/公司组织、RBAC 集合授权以及独立 `admin/` 企业级管理后台的设计见 [MULTI_TENANT_ORG_DESIGN.zh.md](./MULTI_TENANT_ORG_DESIGN.zh.md)。

## 三种形态（S3）

同一个 `persona-server` 二进制就是同步中转的全部服务端实现，三种
部署形态对应 S3 口径：①官方托管=persona 官方跑同一镜像；②自建
relay=本页 compose/cargo；③局域网自建中转=同一二进制绑到现场设备的局域网
地址（`PERSONA_SERVER_HOST=192.168.x.x` 或默认 `0.0.0.0`）。客户端只
改 `base_url`，协议逐字节一致——三形态一致性由「同一 router、同一测试
套件」构成，无需三份实现；差异仅在部署与传输错误形状。

## 前置

- Docker（compose v2）或本机 cargo（workspace 内 `cargo run -p persona-server`）。
- 一个强随机令牌（多设备推荐按设备拆分）。

## 一键起（compose，推荐）

```bash
export PERSONA_SERVER_TOKEN="换成强随机串"   # 单设备；多设备见下
# export PERSONA_SERVER_TOKENS="laptop:tok1,phone:tok2"  # 多设备令牌（可选叠加）
docker compose -f docker/docker-compose.deploy.yml up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/health  # 200
```

说明：

- `PERSONA_SERVER_TOKEN` 未设置时 compose 拒绝启动（`:?` fail-closed：服务器不会以 API 禁用状态悄悄上线）。
- 多设备令牌 `PERSONA_SERVER_TOKENS="laptop:tok1,phone:tok2"`：设备名由令牌推导、客户端不可自报，备份版本按设备归属；legacy 单令牌兼容为 `default` 设备。
- 数据落命名卷 `persona-server-data`（`/data/persona-server.db` + `/data/backups`），容器重启保留。
- 健康检查：`GET /health`（免认证）；`/metrics` 免认证（Prometheus 文本）。

## 本地构建镜像

compose 默认拉 `ghcr.io/<owner>/persona-server:<tag>`。自建镜像：

```bash
docker build -f docker/Dockerfile.server -t persona-server:local .
# 把 compose 的 image 改成 persona-server:local 后同样 up -d
```

## 路由器部署（OpenWrt / iStoreOS ipk）

服务端同时以 musl 静态链接二进制的形态打包为 `packaging/openwrt/` 下的三个
OpenWrt ipk：

| 包                 | 架构                 | 内容                                                                |
| ------------------ | -------------------- | ------------------------------------------------------------------- |
| `persona`          | `x86_64` / `aarch64` | `/usr/bin/persona-server`、procd init 脚本、UCI 样例                |
| `luci-app-persona` | `all`                | LuCI 应用包：controller、CBI 设置页与状态视图（`Depends: persona`） |
| `app-meta-persona` | `all`                | iStore 元数据：应用清单与图标（`Depends: luci-app-persona`）        |

安装顺序 `persona` → `luci-app-persona` → `app-meta-persona`（opkg 会解析
`Depends:` 链，从 iStore 直接选 `app-meta-persona` 会按序带上另外两个）。
nightly 构建在 `nightly` release 上发布四个资产
`persona-nightly-openwrt-{x86_64,aarch64}.ipk` 与
`persona-nightly-openwrt-{luci-app,app-meta}-all.ipk`；版本号 release 从不包含
它们。

UCI 只存非密路径与开关（`/etc/config/persona`）；令牌规格放在 root 独占文件里，
由 init 脚本启动时读取：

    echo 'phone:SECRET,tablet:SECRET2' > /etc/persona/tokens && chmod 600 /etc/persona/tokens

经 LuCI 开启（Admin → Services → Persona Server，带设置页与日志尾随），或直接
`uci set persona.main.enabled='1' && /etc/init.d/persona restart`。
令牌值既不进 UCI 也不进包体，打包面因此仍是零知识；令牌文件缺失或不可读时服务
保持 fail-closed（进程仍会起来，`/api/v1` 返回 503，`/health` 仍 200——`server/src/auth.rs` 与 `packaging/openwrt/etc/init.d/persona`）。

## 环境变量全表

| 变量                                          | 默认                  | 说明                                                                                                                                                        |
| --------------------------------------------- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PERSONA_SERVER_TOKEN`                        | —（必填其一）         | legacy 单令牌；未配且 TOKENS 未配 → `/api/v1` 整体 503（fail-closed），`/health` 仍 200                                                                     |
| `PERSONA_SERVER_TOKENS`                       | —                     | 多设备 `name:token,…`；非法格式启动即错                                                                                                                     |
| `PERSONA_SERVER_HOST` / `PERSONA_SERVER_PORT` | `0.0.0.0` / `3000`    | 监听面；只放内网/127.0.0.1 时按需改 HOST                                                                                                                    |
| `PERSONA_SERVER_DB_URL`                       | —                     | 服务端数据库 URL（`sqlite:…`、`postgres://…` / `postgresql://…`、`mysql://…`）；设置后优先于 `PERSONA_SERVER_DB`                                            |
| `PERSONA_SERVER_DB`                           | `./persona-server.db` | 兼容保留的 SQLite 路径别名（WAL，与 core 身份库分离）；未设 `PERSONA_SERVER_DB_URL` 时生效                                                                  |
| `PERSONA_SERVER_DB_MAX_CONNECTIONS`           | `5`                   | 服务端数据库连接池上限（须 ≥ 1）                                                                                                                            |
| `PERSONA_SERVER_DB_ACQUIRE_TIMEOUT_SECS`      | `10`                  | 从连接池获取连接的超时秒数（须 ≥ 1）                                                                                                                        |
| `PERSONA_SERVER_BACKUP_DIR`                   | `./backups`           | 加密备份落盘目录（`{uuid}.persenc`）                                                                                                                        |
| `PERSONA_SERVER_BACKUP_MAX_VERSIONS`          | `0`（不限）           | 超出删最旧（全局跨设备）                                                                                                                                    |
| `PERSONA_SERVER_OPS_RETENTION_DAYS`           | `0`（不清理）         | 同步 oplog 窗口：开窗 = 放弃向离线超窗设备补发历史；窗口须 ≥ 最慢设备的离线周期                                                                             |
| `PERSONA_SERVER_EVENTS_RETENTION_DAYS`        | `0`（不清理）         | 审计事件副本保留，按 SIEM 摘取周期定                                                                                                                        |
| `PERSONA_HERALD_URL`                          | —（未设）             | Herald 网关 base URL（如 `http://127.0.0.1:8080`）；未设 = 登录感知台账照常，通知关闭                                                                       |
| `PERSONA_HERALD_CHANNELS`                     | `log`                 | 登录 NOTICE/ALERT 外发目标的 Herald 渠道，逗号分隔                                                                                                          |
| `PERSONA_HERALD_API_KEY`                      | —                     | Herald 开启鉴权时随 `x-api-key` 头发送的 API key                                                                                                            |
| `PERSONA_ADMIN_TOKEN`                         | —（未设）             | `/api/v1/admin/*` 应急/初始化令牌（ADMIN-001）；未设 = 令牌轨关闭（仅当不存在任何管理主体时管理面才 fail-closed 503）                                       |
| `PERSONA_ADMIN_ACCOUNTS`                      | —（未设）             | OIDC/Passkey 管理轨的 Super-Admin 引导白名单（账号 id 或用户名，逗号分隔）；库内授予由 `PUT /api/v1/admin/super-admins/{id}` 写入 `accounts.is_super_admin` |

### 数据库引擎（MT-DB-002）

服务端按引擎内置原生迁移：`server/migrations/{sqlite,postgres,mysql}/`，
启动时按 `PERSONA_SERVER_DB_URL` 的 scheme 选择对应集合幂等执行。
既有 SQLite 库不受影响——拆分只移动文件位置，内容与校验和与拆分前一致，
`_sqlx_migrations` 台账照常匹配。`persona-relay` 只应用同一套迁移中的
sync/pairing 子集，且能兼容曾被完整 `persona-server` 迁移过的数据库。
PostgreSQL 要求 12+；MySQL 要求 8.0（`utf8mb4`，CHECK 约束已启用）。

## 客户端接线

备份链（CLI）：`PERSONA_SERVER_URL` + `PERSONA_SERVER_TOKEN` 都非空才启用（fail-closed）；
`persona backup push/list/pull/restore/delete`。 push 不要求解锁； restore 先确认后输口令、staged 复验成功才换库、旧库留 `.bak`。

同步（桌面）：设置页同步 pane 填 URL + token（token 真值进 OS keyring，库里只留占位）→ 设备管理区 join/authorize/revoke → `sync_now` 推拉。
第一台设备 join 时空组自动建组（`bootstrap_group_if_empty`）； 被吊销设备的短期令牌即刻失效（等 TTL 之外），历史密文前向安全靠手动「轮换组密钥」。

登录感知（新设备/异地，PERSONA-DEVALERT-001）：每次 SRP 登录尝试（设备域与账户域）
都进内存台账并分级 INFO / NOTICE / ALERT——已知设备换新址或新设备落在已见址发
NOTICE（`warning`）；新设备落在全库未见址或失败突增（5 分钟内 ≥3 次错误证明）发
ALERT（`critical`）；其余只落台账不外发。台账刻意只在内存：重启后首见判定重新
武装（对安全信号是保守方向）。设了 `PERSONA_HERALD_URL` 时 NOTICE/ALERT 以
fire-and-forget 外发到 Herald；通知只带设备/IP/位置/时间/结果，绝不含 vault
内容，网关不可达绝不阻塞登录。增长有界：设备条目封顶 4096（逐出最久未见）、
位置标签封顶 4096、事件 deque 封顶 512、同设备通知节流为每 60 秒至多一次
（事件照常落台账，只抑制投递）。`GET /api/v1/auth/devices`（Bearer）返回设备
清单：设备名、首末次时间、最近 IP 与位置标签、分位置计数、成功/失败计数。
对端 IP 取自 socket 地址；反代部署下看到的是代理地址（位置信号退化为设备级
——请在威胁模型里登记该部署形态）。空库的首次 sighting 是 INFO 引导：零历史
时不存在「惯常地」可偏离。

设备认证（SRP，DR-2）：`POST /api/v1/auth/register` 需既有 Bearer 作引导链（客户端本地生成 salt/verifier 上传，密码永不出机）→ `challenge` → `verify` 换 15 分钟短期 token；
连续 5 次失败锁 15 分钟。 静态令牌路径保留共存（备份链与事件上报不打断）。

## 端点速查（认证 = Bearer，静态或 SRP 短期）

- `/api/v1/events`（POST/GET）：审计事件批量 ≤500/body ≤1MiB，`client_event_id` 部分去重，游标分页。
- `/api/v1/backups`（POST/GET/DELETE）：流式落盘 256 MiB 上限、同设备最新版本 sha256 去重、下载 ETag=sha256。
- `/api/v1/sync/devices`（POST/GET/DELETE）：设备注册（公钥+设备名）/列出/吊销；`/api/v1/sync/devices/remark`（PUT）：组内设备备注互见（S4）。
- `/api/v1/sync/snapshot`（PUT/GET）：组快照水位锚点。
- `/api/v1/sync/status`（GET）：同步状态。
- `/api/v1/sync/group-keys`（GET/PUT）：设备信封取/传；`/api/v1/sync/group-key/rotate-begin` 以 epoch 乐观锁抢写信封窗口（409 = 后到者重读重试）。
- `/api/v1/sync/oplog`（POST/GET）：push ≤500 条/批幂等（`op_id`），pull 游标增量。服务器不排序不合并（DR-4，裁决在客户端 LWW + 冲突双版本）。
- `X-Persona-Vault` 请求头（MT-CLIENT-001，作用于 `/api/v1/sync/*` 与 `/api/v1/backups`，由 `require_sync_bearer` 统一解析）：在已认证身份之上显式选择目标 `VaultScope`。不携带、空值或 `personal` 表示身份默认库（账号会话 / 已登记 SRP 设备 → 个人账户库；静态令牌或未登记 SRP 设备 → legacy 桶）。`org:<org_id>` 选择组织租户库（`vault_type = "org"`、`vault_id = <org_id>`），服务端强制校验：非 UTF-8、未知选择器值、org id 为空或超 128 字符 → **400**；无账号身份的令牌（静态令牌、未登记 SRP 设备）→ **403**；组织不存在、非成员或 `revoked` 成员 → **404**（不暴露存在性预言）；`invited`/`accepted` 未确认成员 → **403**；`suspended` 冻结组织 → **403**。oplog、设备、快照、组密钥信封、`/sync/status` 的 `head_seq` 以及备份行/保留窗口/去重全部按 `(vault_type, vault_id)` 隔离。注意 `head_seq` 是该库内最大全局 `sync_oplog.seq`（不是每库条数），且推送 oplog 要求设备已注册在同一个 VaultScope 内。
- `/api/v1/auth/devices`（GET）：登录感知设备清单（内存态，重启即重置）。
- `/api/v1/accounts/*`：账号体系（M2）。`register`、`{id}/srp/register|challenge|verify`（SRP 密码认证，见上文 DR-2 之外的第二套账号域）、`{id}/passkeys/create-options|register|login-options`（WebAuthn 仪式）、`{id}/recovery-codes`（生成/验证一次性恢复码）、`{id}/devices`（POST/GET/DELETE 设备授权与吊销）、`{id}/sessions`（POST 建/DELETE 吊销账号会话）。带 Bearer 门禁的写路径：srp/register、recovery-codes 生成、devices、sessions。
- `/api/v1/pairing/*`：同步组动态密码配对的无账号信箱（S1，`docs/sync-group-mode.md`；**不要求 Bearer**）。`POST sessions`（建会话，TTL 600s）、`GET|DELETE sessions/{id}`（回读 salt/队列水位/删会话）、`POST|GET messages/to-host`、`POST|GET messages/to-guest`（GET 即消费；单方向队列 ≤4、payload ≤4KiB、404 合并存在性）。中转不解释 payload。
- `/api/v1/orgs/*`：组织体系（ORG-002，仅账号会话/SRP 设备令牌——静态令牌无账号身份，一律 401）。`POST|GET /`（创建/列我的组织）、`GET|PATCH|DELETE /{org_id}`、`GET|POST /{org_id}/members`（名册/邀请）、`POST /{org_id}/members/accept`（受邀人接受）、`PUT /{org_id}/members/{id}/confirm`（owner/admin 上传封装的 org_key 信封）、`PATCH|DELETE /{org_id}/members/{id}`（角色变更/移除；移除触发 `key_epoch` 轮换）。每次状态迁移都落 `org_events` 审计流。
- `GET /api/v1/orgs/{org_id}/key-envelope`（MT-CLIENT-001）：成员自助取回本人的 `org_key` 加密信封，无需 owner 在线即可挂载组织库。要求账号会话/SRP 令牌且成员状态为 `confirmed`（`require_org_bearer` + `require_org_member`）：非成员与 `revoked` 成员返回 **404**，`invited`/`accepted` 返回 **403**，组织冻结返回 **403**，`confirmed` 行但 `key_envelope` 为 NULL/空返回 **409**（需 owner 重新确认封装）。响应 `{org_id, account_id, role, status, member_epoch, org_key_epoch, key_envelope}`：`key_envelope` 为 `persona-dev-env-1` 信封的 Base64 STANDARD 编码（与 `PUT .../members/{id}/confirm` 一致），`member_epoch` 为 `org_members.epoch`，`org_key_epoch` 为 `organizations.key_epoch`。服务端只出密文，解封在客户端本地用成员 X25519 账户私钥完成。
- `/api/v1/orgs/{org_id}/collections/*|groups/*|policies*|events`（ORG-003，RBAC）：集合 CRUD（`GET` 只列调用方授权覆盖的集合并附有效权限）、`GET|PUT .../collections/{id}/access`（整表替换授权：按成员或分组的 `read_only`/`hide_passwords`/`manage`）、分组 CRUD + `GET|PUT .../groups/{id}/members`（批量授权单元）、`GET .../policies` + `PUT .../policies/{key}`（仅接受已知键，防拼写失误）、`GET .../events`（owner/admin 审计流，游标分页）。
- `/api/v1/orgs/{org_id}/attachments/*`（ORG-004，DR-11）：组织独立加密附件，计入 `storage_quota_bytes` 配额——`POST .../attachments`（流式上传，单文件 32 MiB）、`GET .../attachments[?trash=1]`（回收站仅 owner/admin 可见）、`GET .../attachments/{id}/download`（ETag = sha256）、`DELETE .../attachments/{id}`（软删入回收站）、`POST .../attachments/{id}/restore`（还原）、`DELETE .../attachments/{id}/purge`（owner/admin 彻底清除；软删期间仍占配额，清除才释放）。组织协助重置（DR-6）：`PUT|DELETE .../members/reset-password-key`（成员托管/撤回，受 `allow_org_password_reset` 策略门控）、`POST .../members/{id}/reset-password`（owner/admin 一次性取回托管信封，全程审计）。
- `/api/v1/admin/*`（ADMIN-001，DR-4）：实例级企业管理面。**双轨认证**：`Authorization: Bearer <PERSONA_ADMIN_TOKEN>`（令牌轨），或 Super-Admin 的账户会话令牌（Passkey/SRP 登录签发）/ Persona OIDC Provider access token（OIDC/Passkey 轨，要求 `accounts.is_super_admin = 1` 或在 `PERSONA_ADMIN_ACCOUNTS` 白名单内）。**高危操作强制二次重认证**（`X-Admin-Reauth` 头）：令牌轨重呈 `PERSONA_ADMIN_TOKEN`；SSO 轨须重呈当前会话令牌且底层须为新鲜（≤5 分钟签发）的 Passkey 会话（`auth_method = 'passkey'`）。端点：`GET /overview`、`GET /orgs` + `PATCH /orgs/{id}/quota` + `POST /orgs/{id}/suspend|unsuspend`（冻结期间组织成员 API 全面 403）、`GET /users`（`username`/`status` 过滤）、`POST /users/{id}/lock|unlock`（锁定即拒发新会话，既有会话令牌即时失效）、`DELETE /users/{id}/sessions`、`GET /users/{id}/devices` + `POST /users/{id}/devices/{device_id}/revoke`、`GET /policies` + `PUT|PATCH /policies/{key}`（`registration_mode` = `open`/`invite_only`/`domain_allowlist`、`registration_allowed_domains` 域名数组、`registration_invite_code`——在公开 `POST /accounts/register` 经 `invite_code` 强制执行）、`GET /super-admins` + `PUT|DELETE /super-admins/{account_id}`（保护 env 引导项与最后一名超管防锁死）、`GET /login-watch[?anomalies_only=1]`（`login_watch` 登录台账与异常分层）、`GET /audit`（游标检索，支持 `action`/`resource_type`/`user_id`/`success` 过滤）+ `GET /audit/export`（`format=csv|json|siem`，默认 CSV；`siem` 为 NDJSON 扁平 ECS 风格事件流）。ADMIN-002..005 扩展：`GET /orgs` 额外返回 `collections_live`（未软删集合数）；`POST /orgs/{id}/decommission`（需 `X-Admin-Reauth` 且请求体 `confirm_name` 与组织名完全一致，单事务清除组织/成员/集合/分组/策略/事件/附件元数据/组织备份等租户表并删除磁盘 `org-attachments/{org_id}` 与组织 `.persenc` 备份文件，绝不触碰个人备份；实例级 `audit_events` 保留 `admin.orgs.decommission` 清除摘要）；`GET /org-events`（`org_id`/`event_type`/`actor_account_id` 过滤，`ORDER BY created_at DESC, id DESC` keyset 游标分页）+ `GET /org-events/export?format=csv|json|siem`；`GET /compliance/matrix`（4 条企业安全硬基线合规矩阵 + `allow_org_password_reset` 自愿参考项 + `invite_code_configured` 布尔态，绝不回显邀请码明文）；`GET /diagnostics`（数据库引擎/存活探测、运行时长、保留窗口、Prometheus 计数汇总、Herald 通知通道端点与 `api_key_configured` 布尔态、SMTP 环境变量配置探测并如实标注 `delivery_implemented: false` 直至 MT-RT-001 落地、Passkey/设备认证与登录看门状态，绝不泄露密钥）。所有管理操作落 `audit_events`（`resource_type = 'admin'`，`user_id` 记真实操作者），邀请码等秘密值绝不写入审计。

**独立企业管理后台（`admin/` 包 `persona-admin`，ADMIN-002..005）**：独立于 `desktop/` 与 `website/` 的纯静态 React SPA，仅依赖 `react`/`react-dom`，不携带 Cookie 会话（纯 `Authorization: Bearer` + `credentials: "omit"`，天然免疫 CSRF）。构建与测试：`pnpm install && pnpm --filter persona-admin run lint && pnpm --filter persona-admin run test && pnpm --filter persona-admin run build`，产物在 `admin/dist/`，可由任意静态服务器或 nginx 托管（无需服务端 rewrite，`base: "./"` + hash 路由）。部署安全要求：构建期用 `VITE_ADMIN_CONNECT_SRC="https://vault.example.com"` 把 CSP `connect-src` 收敛到实例源（`vite.config.ts` 自动注入 CSP `<meta>`，`frame-ancestors 'none'` 与完整 CSP/防嵌套/nosniff/`Referrer-Policy: no-referrer` 响应头见 `admin/public/_headers` 与 `admin/deploy/nginx.conf.example`，生产环境务必在 Web 服务器层下发 HTTP 安全头）。登录支持令牌轨（`PERSONA_ADMIN_TOKEN`）与超管账户会话/OIDC 令牌轨；管理令牌仅保存在标签页级 `sessionStorage`（不落 `localStorage`），`X-Admin-Reauth` 重认证凭据只存于弹窗组件内存、用完即销毁；冻结/解冻、注销组织、撤销会话/设备、修改注册策略与超管变更均强制弹出重认证，注销组织还要求输入完整组织名双重确认。

**多 Vault 客户端与集合权限裁决（`core::multi_vault`、`core::authz`，MT-CLIENT-001）**：`MultiVaultRegistry` 同时挂载个人库与多个 `confirmed` 组织库并跟踪当前活动 `VaultTarget`（`Personal` 或 `Org { org_id }`）；切到未挂载组织返回 `NotFound` 且不改变当前活动库，卸载当前活动组织自动回落个人库。挂载时用成员账户私钥本地调用 `open_group_key` 解封 `key_envelope`（密钥存于 `Zeroizing` 内存，`Debug` 输出脱敏）。当 `member_epoch < org_key_epoch` 时组织标记为 `StaleEnvelope`：本地已缓存条目仍可读，但 `org_key_for_sync` 拒绝把过期密钥交给新同步数据加密，直到 `refresh_org_envelope` / `mount_org` 拉取匹配 `org_key_epoch` 的新信封。`OrgApiClient`（feature `remote-auth`）通过 `GET /orgs` 自动发现组织、拉取已确认组织的信封与集合授权并挂载：单组织拉取/解封失败只跳过并卸载该组织，不影响个人库与其他组织；`GET /orgs` 整体失败保持原注册表不动；不再属于本账号的组织自动卸载。`sync_remote_for_target` / `sync_admin_for_target` 通过 `with_vault_scope` 构造带固定 `X-Persona-Vault` 头的 `HttpSyncRemote` / `SyncAdminApi`，所有同步推拉/状态/快照/设备/组密钥请求均携带该头。集合权限（`CollectionPermission::{ReadOnly, HidePasswords, Manage}`，强度 `manage > hide_passwords > read_only`）与服务端 `effective_permission` 完全一致，且只做**收窄**绝不放宽基础 `authorize` 裁决：非 `manage` 一律拒绝 `Export`/写操作/`Backup`/`Sync`；`hide_passwords` 对凭据仅放行 `Use`（绝不允许会暴露明文的 `Read`/`Copy`），对 Passkey/SSH 密钥放行 `Use`/`Sign`；组织库内条目若无对应集合显式授权一律 `Denied`。

## 运维注意

- 备份去重是密文级 sha256：PERSENC1 随机 salt+nonce 使每次 fresh push 密文不同，去重仅防同密文重试；版本数由 `BACKUP_MAX_VERSIONS` 封顶。
- oplog/事件保留窗口一旦开，离线超窗设备靠本地事实源 + 重推幂等补齐（INSERT OR IGNORE 原样回填），视图仍收敛。
- 服务器不防篡改/回滚/扣留（与备份保管同款边界，THREAT_MODEL 已登记）；设备被攻破的爆炸半径 = 该设备可见的全部同步数据（与本机被攻破同级）。
