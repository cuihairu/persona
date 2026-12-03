# Steam Guard 令牌

> [English](/design/steam-guard) | **中文**

一句话定位：Steam Guard 动态码（Valve 的 5 字符 / 30 秒形态）在 persona 内**完全离线**生成——
`shared_secret` 存在 vault 里，算法本地执行，**出码全程不碰任何 Steam API**。导入走
Steam Desktop Authenticator（`.maFile`，base64 密钥）或带 Steam 标记的 `otpauth://`
URI（base32 密钥）；可选的服务器时钟校准是整个功能唯一一次显式无鉴权网络触达。

## 算法（TOTP 的 Valve 变体）

骨架与 RFC 6238 完全一致（HMAC-SHA1、30 秒窗口、BE64 计数器、动态截断），三处偏差：

| 步骤     | RFC 6238   | Steam Guard                                                              |
| -------- | ---------- | ------------------------------------------------------------------------ |
| 密钥编码 | base32     | **标准 base64**（`shared_secret`，通常 20 字节）                         |
| 截断输出 | 十进制数字 | 31 位值（`& 0x7fffffff`）对 26 取模，共五次                              |
| 码形态   | N 位数字   | 26 字母表 `23456789BCDFGHJKMNPQRTVWXY` 上取 5 字符（剔除易混数字与元音） |

Valve 从未发布官方测试向量，因此正确性用三层互相独立的证据钉死
（`core/src/crypto/steam.rs`）：

1. `scripts/steam_guard_verify.py` 产出的 pinned 向量——纯 Python 标准库参考实现，
   语义对齐 ValvePython/steam 的 `guard.py`，与 Rust 侧零共享代码。两条入口都锁定：
   裸计数器与 unix 时间戳（`time // 30`）。
2. 进程内手写 ipad/opad HMAC-SHA1 参考实现，不经过 `hmac` crate 重推每一条码。
3. 结构性断言（字母表成员、确定性、周期回绕）。

从 `otpauth://` URI 导入的 base32 密钥在入库**之前**就归一成同一种 base64 存储形态，
因此两条导入路径产出的码序列逐字节一致。

## 存什么、永不存什么（安全边界）

SDA `.maFile` 是把认证器字段与**高危会话凭据**混在一处的单个 JSON。导入器
（`core/src/import_mafile.rs`）把两类硬性分开：

| maFile 字段                                                                                    | 处置                                                                                                         |
| ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `shared_secret`                                                                                | 存储（加密载荷，标准 base64）                                                                                |
| `account_name`                                                                                 | 存储（标签 + username）                                                                                      |
| `serial_number`                                                                                | 存储（设备标识；非机密）                                                                                     |
| `device_id`、`identity_secret`                                                                 | 存储（SDA 设备 id / 交易确认 HMAC 密钥）                                                                     |
| `revocation_code`                                                                              | **永不存储**——导入时醒目展示，并要求用户确认已另行保存（一次性紧急重置码属于离线记录，不属于会同步的 vault） |
| `uri`                                                                                          | 不存储——只用来与 `shared_secret` 做 base32 交叉核验（不一致 = 醒目警告，以 `shared_secret` 为准）            |
| `Session` 对象、`access_token`、`refresh_token`、`OAuthToken`、`SteamLoginSecure`、`WebCookie` | **永不存储、永不落日志**——持有任意一个等于接管 Steam 会话；导入时列入「NOT stored」清单，被一切存储面拒绝    |

出码只读加密载荷：不存在任何让会话凭据或重置码进入出码、日志或同步的代码路径。

## 时钟校准（可选；唯一的网络触达）

宿主机时钟会漂移。`totp steam-time` 可选地向 Steam 的**无鉴权**
`ITwoFactorService/QueryTime` 端点校准：

- **边界**：这是本功能点名的唯一 Steam 端点。请求不带任何参数、不带任何账号标识、
  不带任何 vault 内容；响应就是一个服务器时间戳。从不运行该命令的部署**零 Steam API
  调用**。
- 得到的偏移（加到本地时钟上的秒数）存在**本机的 CLI 配置文件**里——刻意不进 vault
  settings：settings 会跨设备同步，同步过去的偏移会毒化别的机器的时钟。
- 没有偏移时出码直接用本地时钟（回退是默认态，不是错误态）。RFC TOTP 条目永远不受
  Steam 偏移影响。
- `--check` 只查询不落盘；`--clear` 回到本地时钟。

桌面端经同一核心调度器出码（`core::crypto::game_token` → 5 字符码 + 剩余秒数倒计时）；
桌面侧校准 UI 是后续工作项。

## 存储兼容

`GameTokenData` 遵循凭据载荷的字段追加规则：新字段只能以 `#[serde(default)] Option`
追加在尾部，旧密文形态经 `CredentialData::from_bytes` 的容错读保持可读
（bit-for-bit 回写比对）：

| 形态 | 字段数                      | 读作                                                 |
| ---- | --------------------------- | ---------------------------------------------------- |
| v1   | 5（`identity_secret` 之前） | `identity_secret`/`device_id`/`serial_number` = None |
| v2   | 7（`serial_number` 之前）   | `serial_number` = None                               |
| 当前 | 8                           | —                                                    |

## CLI 面

```bash
# 导入 SDA 导出（单文件或整目录；批量失败逐文件报告并跳过）
persona totp steam --identity alice --file ~/maFiles/

# 从带 Steam 标记的 otpauth URI 导入（base32 → base64 归一；必须有 Steam 标记
# —— `Steam:` 前缀或 issuer=Steam——避免把普通 RFC TOTP 种子误当 Steam 解码）
persona totp steam --identity alice --otpauth "otpauth://totp/Steam:alice?secret=..."

# 直接用 base64 shared_secret 手工录入
persona totp setup-steam --identity alice --secret "<base64>" --account alice

# 出码（5 字符 + 剩余秒数；--watch 持续刷新）
persona totp code --id <uuid>

# 服务器时钟校准
persona totp steam-time --check   # 只看偏移
persona totp steam-time           # 查询并保存偏移
persona totp steam-time --clear   # 回到本地时钟
```

## 威胁模型备注

- **挡住的**：导入环节的会话凭据泄漏（硬拒绝）、重置码经 vault 外泄（永不存储）、
  密钥编码静默搞错（导入时 base32/base64 交叉核验）、时钟漂移导致的码失效
  （可选校准 + 本地回退）。
- **不声称的**：`shared_secret` 本身与 Steam 账号的 2FA 因子同等敏感——vault 被攻破
  等于认证器被攻破，与存储任何 TOTP 种子的信任模型一致。重置码刻意放在 vault 之外，
  使 vault 失守时无法顺带重置令牌。
