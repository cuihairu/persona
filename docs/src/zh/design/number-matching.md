# 数字匹配授权（Number Matching）

> English | **中文**

一句话定位：Persona 的敏感操作（导出、新设备配对、密钥共享变更等）增加**第二设备数字确认**：
发起方屏幕上显示一个短 CSPRNG 数字，配对的审批设备（手机）必须**输入这个数字**并用配对密钥
签名决策，操作才被放行。纯点"批准"不再构成充分确认。

参考：[CISA：在 MFA 应用中实施号码匹配](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf)、
[Microsoft Entra number matching](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-number-match)、
IETF [cross-device authentication BCP 草案](https://datatracker.ietf.org/doc/draft-ietf-oauth-cross-device-security/)。

## 它防什么、不防什么（安全边界）

| 威胁                              | 是否防御 | 依据                                                                          |
| --------------------------------- | -------- | ----------------------------------------------------------------------------- |
| 误批准 / 麻木批准（推送疲劳盲点） | ✅       | 输入数字强制用户看向发起方屏幕，确认操作上下文                                |
| 推送轰炸（批量骚扰推送）          | ✅       | 输入框 + 每分钟频控 + 连续拒绝静默期                                          |
| 中继侧篡改 / 伪造挑战             | ✅       | 挑战 E2EE 信封 + 决策签名，中继只存哈希                                       |
| 设备冒充（伪手机应答）            | ✅       | 每设备独立子密钥，签名可归因、不可移花接木                                    |
| 重放已批准的决策                  | ✅       | 挑战一次性（终态后任何二次提交拒绝）                                          |
| **实时钓鱼（受害者被诱导批准）**  | ❌       | 攻击者把受害者看到的数字转述回去即得合法批准——Okta/Microsoft 官方均承认此边界 |
| 端侧键盘记录 / 屏幕窥探           | ❌       | 超出本机制目标                                                                |

**结论（规范性）**：number matching 是**过渡形态**，终点是 WebAuthn passkey（origin 绑定 +
用户在场验证，结构性抗钓鱼）；见 [Passkey 终局](/zh/design/passkey-endgame)。本文不声称抗钓鱼。

## 角色

| 角色                | 谁                            | 职责                                     |
| ------------------- | ----------------------------- | ---------------------------------------- |
| 发起方（requester） | 桌面 vault / Connect 自动化   | 生成挑战、大字显示、密封推送、轮询决策   |
| 审批方（approver）  | 配对手机                      | 收推送、**强制输入数字**、签名决策       |
| 中继（relay）       | persona-server `/api/v1/nm/*` | 挑战台账、验签、防重放、频控、panic 扇出 |

中继与 `/pairing` 信箱的关键差别：NM 路由全部 **Bearer 门禁**（设备身份来自令牌）——验签与
频控都要挂在设备身份上，无账号信箱（session_id 即能力）满足不了这两件事。E2EE 性质保留：
挑战数字与上下文只在密封信封里，中继只见哈希与密文。

## 协议

### ① 挑战生成（core，`core/src/auth/number_matching.rs`）

- 位数可配 3-6（默认 3）；首位 1-9（无前导零），其余 0-9，逐位 CSPRNG 拒绝采样（无模偏差）。
- `txid`（客户端 UUID）绑定整个事务；`expires_at = now + 120s`（`NM_TTL_SECS`）。
- 一次性：中继侧挑战进入任一终态后，对该 txid 的任何再次提交一律拒绝。
- 错 3 次（`NM_MAX_ATTEMPTS`）作废（`failed` 终态）。

### ② 上下文摘要

`NmContext { device_name, operation, initiated_at, relying_party? }` 规范化 JSON 后取
SHA-256（base64）。手机端**必须展示**同一上下文，签名绑定摘要——改一个字的上下文即签名失效。

`relying_party` 仅在敏感操作是一次 OIDC 第三方登录时出现（[OIDC Provider](/zh/design/oidc-provider)）：
审批屏此时额外展示注册的客户端名与提供方观测到的 authorize 请求源 IP，且摘要同时绑定两者——
被调换或伪造的「你正在登录的网站」行会让签名失效。`None` 序列化时不产出该字段，既有上下文
（及其摘要）保持逐位一致：老发送端与老接收端互通不变。

### ③ 推送腿（E2EE 信封）

`seal_challenge(group_key, payload)`：布局
`txid_len(2B BE) ‖ txid ‖ nonce(12B) ‖ AES-256-GCM 密文(含 16B tag)`。密钥
`HKDF-SHA256(ikm=同步组密钥, salt="persona-nm-v1", info="nm-chal-v1"+txid)`——每个挑战
独立密钥，解密后再校验载荷内 txid 与头部一致。只有持组密钥的两台设备能解。

### ④ 决策腿（Ed25519 签名）

每设备子密钥：`SigningKey = HKDF(组密钥, info="nm-sign-v1"+device_id)`——签名可归因到设备，
组内成员不能替彼此签名。手机先向中继登记验签公钥（`PUT /nm/pubkey`，一次）。

回执 `NmResponseEnvelope { payload, signature }`，签名域
`"persona-nm-resp-1" ‖ payload 原文字节`；payload =
`{txid, number, context_digest, decision(approve/deny/panic), same_device}`。

**双层验签**：中继用登记公钥验签 + 哈希比对数字（它存 `number_hash`，从未见过数字）+ TTL +
一次性；发起方拿到终态后用本地派生的对方公钥**独立再验一次**（不信任中继的裁决位）。

### ⑤ 不是本人（panic）

decision = `panic`：挑战记 `panicked`，中继向**所有已知设备**（NM 已登记 ∪ 挑战台账出现过的
设备，不含 panic 提交者本身）扇出告警（`GET /nm/alerts` 信箱语义，读后删）。发起方收到后
**立即锁定 vault 并取消待决操作**。

## 防轰炸

| 机制           | 值                                                               | 位置                                 |
| -------------- | ---------------------------------------------------------------- | ------------------------------------ |
| 挑战频控       | 每发起方 3 次/分钟（`NM_MAX_CHALLENGES_PER_MINUTE`）             | 中继，429                            |
| 连续拒绝静默期 | 审批方连续 3 次 deny/panic 后 300 秒（`NM_DENIAL_SILENCE_SECS`） | 中继，429；approve 清零计数          |
| 数字输入框     | 禁止纯点按批准（跨设备）                                         | 客户端 UI 面（本单交付协议与命令面） |

**同设备降级**（Microsoft same-device 先例）：发起方 = 审批方时，确认退化为普通
Approve/Deny（无数字、无推送）——用户就在这块屏幕前，输数字无意义。降级确认仍走同一台账
（签名 + 一次性），保审计一致。同设备确认豁免每分钟频控（本地 UI 确认不是推送），但仍受
静默期约束。

## 路由（`/api/v1/nm/*`，全部 Bearer）

| 路由                                  | 方向     | 语义                                                   |
| ------------------------------------- | -------- | ------------------------------------------------------ |
| `PUT /nm/pubkey`                      | 审批方   | 登记/替换本设备验签公钥                                |
| `POST /nm/challenges`                 | 发起方   | 创建挑战（频控 + 静默期前置检查）                      |
| `GET /nm/challenges/inbox`            | 审批方   | 我的待决挑战（轮询不消费，应答或过期才终态）           |
| `POST /nm/challenges/{txid}/response` | 审批方   | 提交签名决策（一次性；二次提交 = 409 replay rejected） |
| `GET /nm/challenges/{txid}`           | 发起方   | 决策状态（终态带签名回执，供本地独立验签）             |
| `GET /nm/alerts`                      | 所有设备 | panic 告警（读后删）                                   |

## 客户端面

- **core**：`number_matching.rs`（纯协议，无 I/O）+ `nm_http.rs`（`remote-auth` feature，
  桌面/手机桥共用的类型化客户端）。
- **桌面**：`number_matching_begin` 等命令面 + `persona://nm-challenge` 事件（前端大字
  数字 + 上下文弹窗）；真实机器上的 UI 走查归桌面 QA 批次。
- **手机桥**：`persona_nm_enroll / persona_nm_poll / persona_nm_respond`（`mobile/rust`，
  C ABI 信封同 remote 系列）。**强制输入框的原生 UI**（Kotlin/Swift/ArkTS）归移动端原生
  批次；验收层手机为模拟端。

## 验收（双设备 E2E，`server/src/api/number_matching.rs` tests）

| #   | 场景                                                   | 测试                                                                        |
| --- | ------------------------------------------------------ | --------------------------------------------------------------------------- |
| 1   | 正确数字放行（含 E2EE 拆信封 + 双层验签）              | `dual_device_e2e_correct_digit_approves`                                    |
| 2   | 错数字拒绝（计数）+ 错 3 次作废                        | `wrong_digit_is_refused_and_three_strikes_fail`                             |
| 3   | 超 TTL 作废（收件箱扫除 + 迟到应答拒绝）               | `expired_challenge_is_invalidated`                                          |
| 4   | 重放拦截                                               | `replayed_response_is_rejected`                                             |
| 5   | 拒绝广播（发起方/旁观者收到、提交者不收、读后删）      | `panic_rejection_broadcasts_alerts_to_every_other_device`                   |
| 6   | 频控 / 静默期 / approve 清零                           | `challenge_rate_limit…`、`consecutive_denials…`、`approve_resets…`          |
| 7   | 同设备降级                                             | `same_device_downgrade_skips_the_number`                                    |
| 8   | 越权应答/轮询、伪造签名、未登记设备、重复 txid、未鉴权 | `cross_device…`、`forged_signature…`、`duplicate_txid…`、`unauthenticated…` |

## 关联

- [OIDC Provider（第三方登录）](/zh/design/oidc-provider)（骑在这条批准腿上的第三方登录）
- [Passkey 终局](/zh/design/passkey-endgame)（终点认证因子）
- [跨进程会话契约](./session-contract)（敏感操作门禁的宿主）
- [同步组配对信箱](https://github.com/cuihairu/persona/blob/main/docs/sync-group-mode.md)（E2EE 骨架的来源）
- [Principal 与 Action 授权体系设计](./principal-action)（后续 AUTHZ 批次把 NM 作为其中一种裁决原语）
