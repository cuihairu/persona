# OIDC Provider（第三方登录）

> English | **中文**

一句话定位：persona-server 增加一个小型 **OpenID Connect Provider 面**，第三方应用（RP）
可以通过标准 `authorization_code + PKCE` 流程登录 persona 账号——而批准环节**不是浏览器里
点一下**：它就是既有的[数字匹配授权](/zh/design/number-matching)（在配对设备上批准），并把
RP 的注册名与请求源 IP 绑定进签名上下文。

## 为什么自研（crate 评估）

- `oxide-auth` 0.6.1：没有 OIDC 面，没有 axum 前端，2.5 年无发版。
- `oauth-as`：只有 OAuth 2.1 AS（没有 id_token / userinfo / discovery），且钉死一个与本
  workspace 冲突的 ed25519-dalek 版本。
- 依 Kanidm 先例，Provider 面 = **axum handler + 纯协议模块**（`core/src/auth/oidc/`）+
  **EdDSA（Ed25519）compact JWS**，复用 auth 其余部分的同一批 `ed25519-dalek` 密钥。
  server crate 不直接依赖 ed25519-dalek：core 暴露基于 seed 的辅助函数
  （`sign_eddsa_seed` / `kid_from_seed` / `jwk_from_seed`），server 只处理不透明的
  32 字节 seed。

## 配置（fail-closed）

| 环境变量                    | 作用                                                                                    |
| --------------------------- | ---------------------------------------------------------------------------------------- |
| `PERSONA_OIDC_ISSUER`       | 启用本面；值为 issuer 基 URL（如 `https://id.example.com`）。未设置 = 所有 OIDC 路由 503 |
| `PERSONA_OIDC_AUTO_APPROVE` | `true` 时动态注册立即激活（单人运维场景）。默认：注册落为 `pending`                       |

## 面与路由

**浏览器面**（无 Bearer；RP 的用户代理访问）：

| 路由                                    | 语义                                                                   |
| --------------------------------------- | ----------------------------------------------------------------------- |
| `GET /.well-known/openid-configuration` | discovery 文档                                                          |
| `GET /.well-known/jwks.json`            | 签名公钥 JWK（EdDSA）                                                   |
| `GET /oidc/authorize`                   | 授权请求（RP 用 JSON；纯浏览器落 HTML 轮询页）                          |
| `POST /oidc/token`                      | authorization_code 授予（强制 PKCE S256；三种客户端认证形态）           |
| `GET /oidc/userinfo`                    | Bearer 访问令牌 → `{ "sub": … }`，**仅此而已**                          |
| `POST /oidc/register`                   | 动态客户端注册（RFC 7591）→ 默认 `pending`                              |

**管理面**（`/api/v1/oidc/*`，由既有设备 Bearer 令牌把门——桌面即运维台；core 提供
`OidcManagementClient`）：

| 路由                                              | 语义                                                    |
| ------------------------------------------------- | --------------------------------------------------------- |
| `GET /api/v1/oidc/clients`                        | 列出已注册 RP 与状态                                      |
| `POST /api/v1/oidc/clients/{id}/status`           | 激活 / 停用某 RP（注册审核开关）                          |
| `GET /api/v1/oidc/authorizations/pending`         | 批准队列（可选 `account_id` 过滤）                        |
| `POST /api/v1/oidc/authorizations/{id}/decision`  | 批准 / 拒绝；**批准必须携带 NM 证据**（见下）             |

## 登录流程（RP ⇄ Provider ⇄ 运维设备）

1. **注册**——RP POST 自己的 redirect URI + 认证形态。状态 `pending`（或在
   `PERSONA_OIDC_AUTO_APPROVE` 下 `active`）。每次管理动作都进审计台账
   （`client_registered` / `client_approved` / `client_revoked`）。
2. **授权**——RP 把用户重定向到 `/oidc/authorize`，带 `response_type=code`、精确注册的
   `redirect_uri`、`scope=openid`、`code_challenge`（仅 S256——plain 拒绝）、可选
   `state`/`nonce`，以及指名 persona 账号的 `login_hint`。Provider 校验：客户端
   `active`、redirect 精确匹配（**先于**其他校验——防开放重定向）、scope、PKCE 形态、
   账号存在，随后按客户端限流（10 次 authorize/分钟）。pending 行存活 300 秒；请求审计
   记录提供方观测到的源 IP。
3. **数字匹配批准**——桌面轮询 pending 队列，展示谁在请求（客户端名 + 源 IP），并以此
   RP 上下文发起 NM 挑战。手机审批屏展示该上下文；签名的上下文摘要绑定 RP 字段
   （[数字匹配 §②](/zh/design/number-matching)）。桌面随后**带 NM 证据**（`nm_txid` +
   签名回执）提交决策；Provider 自行复核中继台账：挑战必须是 `approved` 且
   requesting_device 正是提交决策的设备（否则 403）。旁观设备不能批准；仅有 NM 证据也
   不能批准（提交者必须是挑战发起方）。
4. **码跳**——批准的决策铸出 256 位授权码，只存其 SHA-256 哈希，明文一次性交给桌面
   （浏览器轮询页经重定向 URL 收到它）。码 TTL 120 秒，一次性（原子消费；重放 →
   `invalid_grant`）。
5. **令牌**——RP 以码 + PKCE verifier（+ 客户端认证：`none` / `client_secret_basic` /
   `client_secret_post`；密钥只存哈希、常数时间比较；RFC 6749 §2.3.1——`client_id`
   可在 Basic 头或 body，两者同现且不一致 = 统一 `invalid_client`）换取响应：
   `access_token`（600 秒，存哈希）+ EdDSA `id_token`
   （`iss/sub/aud/azp/nonce/exp/iat/auth_time`，`amr: ["nm"]`）。
6. **userinfo**——RP 能取到的身份只有不透明账号 id。没有邮箱、没有用户名、没有档案：
   仅认证，不流出任何 persona 数据。

## 第三方客户端的零信任姿态

- **注册审核**：新 RP 落 `pending`；由运维者（从已配对、已 NM 注册的设备）激活或停用。
  自动批准是显式 opt-in。
- **分面限流**：authorize 按客户端封顶；每条管理路由都要求设备 Bearer；NM 自身另有
  防轰炸限流。
- **审计台账**：`oidc_audit` 记录注册、审核、authorize 开始/批准/拒绝、令牌签发以及每一条
  令牌拒绝及其原因阶段——验收测试对链路全程断言。
- **仅认证、零数据外流**：userinfo 只返回 `sub`；scope 仅 `openid`。

## TTL

| 对象          | TTL    | 说明                              |
| ------------- | -------- | ----------------------------------- |
| pending 授权  | 300 秒   | 每次轮询清扫过期行                  |
| 授权码        | 120 秒   | 一次性，存哈希                      |
| 访问令牌      | 600 秒   | 存哈希；userinfo 查过期             |
| id_token      | 600 秒   | EdDSA compact JWS，`kid` 钉在 JWKS  |

## 与数字匹配及 passkey 终局的关系

Provider 的 `amr` 字段已经记录登录**用什么证明**（今天是 `["nm"]`）。数字匹配是过渡形态：
它不抗实时钓鱼（攻击者转述受害者看到的数字即得有效批准——Okta/Microsoft 官方承认此边界）。
终点是 [passkey](/zh/design/passkey-endgame)（WebAuthn origin 绑定）：将来 passkey 断言以
`amr: ["passkey"]` 接入，协议零改动，切换点就在 OIDC 批准 UI。

## 验收

`server/src/api/oidc/tests.rs`（11 个场景）对真实 router + sqlite 迁移走完全流程：动态注册
→ 运维激活 → authorize（pending 队列、JSON 面）→ 经未改动的中继做 E2EE 数字匹配批准 →
NM 绑定决策（发起设备交叉核验）→ 302 重定向带 `code`+`state` → 令牌交换（Basic + PKCE）
→ id_token 经 core `verify_eddsa` 对 JWKS 验签 → userinfo `{sub}` → 码重放拒绝 → 审计链
断言。反例面：pending 客户端不能授权、redirect 不精确匹配、plain PKCE 拒绝、错 verifier
失败但码存活、旁观设备 403、拒绝终态化、authorize 限流、停用面 503、管理面需 Bearer、未知
`login_hint`。core 另有协议套件（JWS/PKCE/注册校验，12 测试）与线级 mock 的管理客户端
（2 测试）。

## 相关

- [数字匹配授权](/zh/design/number-matching)（批准腿及其安全边界）
- [Passkey 终局](/zh/design/passkey-endgame)（终点认证因子）
- [安全设计](/zh/design/security)（E2EE 组密钥、设备子密钥）
