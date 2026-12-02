# 数字匹配授权 · 调研与设计（2026-12-03）

日期：2026-12-03。用户令：立项「类微软登录弹窗数字匹配授权」并要求调研 Apple/微软/Steam 的接入性；随后追加「server 端提供 API 给网站接入（OIDC）」。
状态：调研完成，单 1（number matching）在飞，单 2（Steam TOTP）与单 3（OIDC Provider）已排队。

## 0. 调研结论（全部带证据）

### 0.1 三家机制对账

| 厂商  | 机制                                                                                                                                                                                                                                                                                                                                 | 第三方可接入性                                                                                                                                  | 证据                                                                            |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Apple | 「Confirm Secure Login」实为受信任设备验证码：新设备登录→手机弹通知→点允许→手机显示 6 位码→输到新设备。方向与数字匹配**相反**（码从手机搬到屏幕）                                                                                                                                                                                    | ❌ 完全封闭。无公开协议/API，锁死在 Apple 账号+iCloud 钥匙串体系。第三方在 Apple 平台只能做 Credential Provider 自动填充扩展或 WebAuthn passkey | support.apple.com/102606, /102660, /102195                                      |
| 微软  | Entra ID Authenticator number matching：屏幕显 2 位数字→手机 App 内**输入**该数字才批准。2023-05 起全量强制不可退出（learn.microsoft.com how-to-mfa-number-match：'When users respond to an MFA push notification by using Authenticator, they see a number. They need to enter that number into the app to complete the approval.') | ❌ 封闭在 Entra 租户策略内。无第三方复用 Authenticator 推送的公开 API。唯一路径是把应用联邦到 Entra（OIDC RP），等于认证外包                    | learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match |
| Steam | Steam Guard 移动验证器：5 位字母数字码、30 秒轮换。注意：不是 6 位、不是 5 分钟窗口（5 分钟是邮件码有效期，业界以讹传讹）                                                                                                                                                                                                            | ⚠️ 无官方 API，但算法已被完全逆向，4 个独立开源实现字节级一致                                                                                   | github.com/geel9/SteamAuth, ValvePython/steam guard.py, dyc3/steamguard-cli     |

### 0.2 Steam TOTP 变体算法（可本地实现）

骨架与 RFC 6238 完全一致：HMAC-SHA1(key=shared_secret, msg=8字节大端时间步) + 30s 时间步 + 动态截断（offset=hmac[19]&0x0F，取 4 字节组 31 位整数）。
唯一差异在输出编码：不用 10^6 取模出 6 位数字，而是用 26 字符表 `23456789BCDFGHJKMNPQRTVWXY`（去掉 0/1/O/I/L/U 易混字符）五次取模整除出 5 位码。
关键工程细节：

- shared_secret 在 maFile 里是 Base64、在 otpauth:// URI 里是 Base32，导入时需识别格式
- Steam 服务器时间与 UTC 有偏移，需 ITwoFactorService/QueryTime（无鉴权）校准，失败回退本地时钟
- maFile 完整字段：shared_secret（登录码）/identity_secret（交易确认签名，可后续）/serial_number/revocation_code/device_id/account_name
- 合规边界：纯本地计算（路径 A），零 Steam API 调用，不做代登录/代确认——Bitwarden/KeePassXC/1Password 同款做法

### 0.3 数字匹配无开放标准

- TOTP/HOTP 有 RFC 6238/4226，但 number matching 本身**没有 RFC/开放标准**
- Cisco Duo Verified Push：唯一提供公开第三方 Auth API（/preauth 返回 txid/verification_code/expiration），但后端绑死 Duo 云，非开源
- Okta number challenge：3 选 1 点击式，平台专有；官方承认 'Number matching isn't as strong as phishing-resistant MFA factors like Passkey (FIDO2 WebAuthn)'
- PingID/CyberArk/Google 均有同款，全部专有
- 最接近的权威参考（描述性 BCP，非协议）：
  - CISA fact sheet《Implementing Number Matching in MFA Applications》：cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf
  - IETF draft-ietf-oauth-cross-device-security（Request Initiation Verification 节：建议用户在消费设备输入一次性 OTP/PIN 确认发起）
- 结论：persona 必须自建协议，但只需在现有 E2EE pairing 信箱上加一层 challenge，成本低

## 1. 单 1 设计：数字匹配授权（自建协议）

复用 `server/src/api/pairing.rs` 的 E2EE 双向轮询信箱（session_id 即 capability token，中继读不到内容）：

1. challenge 生成（core）：CSPRNG 3 位数字（可配 3-6），绑 txid/session_id，TTL 120s，一次性，错 3 次作废
2. 桌面端：敏感操作（解锁 vault/导出/新设备 pairing/密钥共享变更）触发授权，大字显示数字+上下文（设备名/操作描述/时间）
3. challenge 经 E2EE mailbox 推到手机
4. 手机端：**强制输入数字**（非点击批准）→ 配对密钥签名 {txid, 数字, 上下文摘要, approve/deny} 回传 → server 验签+防重放；提供「不是本人」一键拒绝并广播告警
5. 防轰炸：challenge 频控（每分钟上限）+连续拒绝静默期；同设备发起降级 Approve/Deny（微软 same-device 先例）
6. 安全边界（对齐 CISA 口径，写进用户文档）：number matching 防误批/防推送轰炸，**不抗钓鱼**；WebAuthn passkey 为抗钓鱼升级路径

验收：双设备 E2E——正确数字放行/错数字拒绝/超 TTL 作废/重放拦截/拒绝广播。

## 2. 单 3 设计：OIDC Provider（网站接入通用能力）

业界先例：Duo Auth API 即此模式（第三方网站调 Duo 云接口，页面显示验证码，用户手机输数字批准）。persona 做自托管版。

架构：

```
网站 ──OIDC──> persona-server（发 challenge、验签、出 id_token）
                  │ E2EE mailbox（已有）
                  ▼
             手机 App（输数字批准）
                  ▲
        桌面端/浏览器扩展 显示数字+网站名（RP 上下文，需泛化）
```

要点：

1. OIDC Provider 面：authorize/token/userinfo 端点+动态 client 注册；Rust 生态优先复用现成 crate（openidconnect/oidc-rs，基于开源则如实标注），id_token 的 amr 标注认证因素（number_matching）
2. challenge 绑 RP 上下文：手机端批准页必显——网站名（client）/请求操作/发起 IP 归属/时间，防仿冒钓鱼
3. 浏览器侧展示：桌面弹窗/扩展同步显示数字+网站名
4. 信任边界：第三方 client 默认零信任——注册审核开关/每 client 频控/审计逐条记 client_id；**敏感 scope（读密码）默认不授予 OIDC client（只做认证不出数据）**
5. passkey 终局（二期底座）：core 加 WebAuthn/FIDO2 server 面（registration/authentication ceremony），persona 移动端作 roaming authenticator 路径落文档；**数字匹配是过渡，passkey 是终点**
6. 验收：测试 RP 网站（docker 或 axum demo）走通完整 OIDC+数字匹配登录；协议消息与 E2EE 兼容；审计可查

## 3. 证据 URL 清单

- 微软 number matching：https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match
- 微软 MFA fatigue 防御：https://techcommunity.microsoft.com/blog/microsoft-entra-blog/defend-your-users-from-mfa-fatigue-attacks/2365677
- Apple 受信任设备登录：https://support.apple.com/102606
- Apple 验证码自动显示：https://support.apple.com/102660
- iCloud 钥匙串安全机制：https://support.apple.com/guide/security/icloud-keychain-security-overview-sec1c89c6f3b/web
- Duo 安全方法指南：https://duo.com/docs/authentication-methods-security-guide
- Duo Verified Push：https://duo.com/blog/verified-duo-push-makes-mfa-more-secure
- Okta number challenge：https://support.okta.com/help/s/article/what-triggers-a-number-challenge-in-okta-verify
- Okta API 状态机（3-number challenge）：https://developer.okta.com/docs/reference/api/authn/#response-example-waiting-for-3-number-verification-challenge-response
- CISA fact sheet：https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf
- IETF cross-device security 草案：https://datatracker.ietf.org/doc/html/draft-ietf-oauth-cross-device-security
- RFC 6238（TOTP）：https://datatracker.ietf.org/doc/html/rfc6238
- Steam Guard FAQ（30 秒码官方口径）：https://help.steampowered.com/en/faqs/view/7EFD-3CAE-64D3-1C31
- SteamAuth 逆向实现（C#）：https://github.com/geel9/SteamAuth/blob/master/SteamAuth/SteamGuardAccount.cs
- ValvePython/steam guard.py：https://raw.githubusercontent.com/ValvePython/steam/master/steam/guard.py
- steamguard-cli（Rust，同语言参考）：https://github.com/dyc3/steamguard-cli
- maFile 格式文档：https://github.com/Kvisk/steam-authenticator-android/blob/main/docs/MAFILE_FORMAT.md
- Steam Web API ToS：https://steamcommunity.com/dev/apiterms
- IAuthenticationService/ITwoFactorService 社区文档：https://steamapi.xpaw.me/
