# 手机端扫一扫 · ② 扫码登录服务器（设计待审）

日期：2026-11-30。用户令：「如果登录服务器可以通过扫一扫登录」。
依据：手机端已有 SRP 远程登录桥（`persona_remote_register_device` / `persona_remote_login`，见 `mobile/README.md`），服务器已有 SRP 三端点（`/api/v1/auth/register|challenge|verify`、`/api/v1/accounts/{id}/srp/*`）与零账户配对中继（`/api/v1/pairing/*`）。设计目标：**复用既有 SRP/配对协议，二维码只承载“一次性 challenge 句柄”，不承载任何密码/密钥**。

## 0. 现状（实证）

- `docs/REMOTE_AUTH.md`：SRP 抽象（register→challenge→verify，15 分钟 bearer）；`HttpRemoteAuthProvider` 真实 TCP 往返已测。
- `mobile/rust/src/business.rs`：`persona_remote_login(base_url, device_name, password)` —— 手机已能 SRP 登录，但要手输 base_url + password。
- 服务器已有 `/api/v1/pairing/*` 零账户配对中继（动态密码 PAKE，短时一次性）与 account SRP 端点。
- 三端零扫码代码。

## 1. 威胁模型（先定边界，避免瞎搞）

1. 二维码**绝不能**包含：主密码、Bearer token、session_key、SRP verifier、设备凭据。只含一个**一次性、短 TTL、单用途的登录句柄**（随机 ≥128bit）。
2. 扫码授权必须**双向确认**：手机显示“服务器 X 请求登录，设备 Y”，用户点确认才继续；桌面端轮询到“已确认”才拿 token。
3. 句柄单次消费：服务器校验一次即失效；超时（建议 120s）自动失效；失败 N 次锁死。
4. 不依赖公网中继的信任：二维码可来自本地 LAN 或自托管 relay，base_url 在句柄里由服务器自报并**手机端二次确认域名**（防钓鱼）。

## 2. 协议设计（复用既有端点，新增最小面）

### 新增服务器端点（最小）

```
POST /api/v1/login-qr/create      { device_hint?, scope? }  -> { handle, poll_url, expires_in }   [需已认证的桌面会话]
GET  /api/v1/login-qr/poll?handle= -> { state: pending|approved|denied|expired }                 [桌面轮询]
POST /api/v1/login-qr/approve     { handle, srp_M1 }        -> { state: approved }                [手机扫码确认，走既有 SRP verify]
```

- `handle`：一次性随机句柄，服务器内存/DB 存 `{handle, created_at, state, bound_device}`，TTL 120s
- 桌面端把 `persona://login?h=<handle>&u=<base_url>` 编码成二维码（显示给用户扫）
- **授权链仍走 SRP**：手机扫到 handle → `poll` 拿 challenge → 用既有 `persona_remote_login` 的 SRP 数学完成 `M1` → `approve(handle, M1)` → 服务器 SRP verify → 发 15 分钟 bearer（既有 token 逻辑）
- 桌面 `poll` 拿到 `approved` 后用既有 token 会话继续——**二维码只做“把两个已认证端点连起来”，不引入新的登录凭据**

### 二维码内容（严格最小）

```
persona://login?h=<128bit handle>&u=<base_url>&n=<device_hint>
```

不含密码/token/密钥。`u` 由服务器自报，手机端显示并要求用户确认域名后才继续 SRP。

### 三端手机 UI

- 扫到 `persona://login` → 解析 handle/base_url → 显示“服务器 u 请求登录（设备 n）”→ 用户确认/拒绝
- 确认后调**既有** `persona_remote_login`（SRP），成功再调 `approve`
- 鸿蒙若无相机条码 API，支持从相册选二维码图片解析（同 ① 的限制）

### 桌面/网页端（生成二维码）

- CLI `persona login-qr`（需已有 bearer）→ 输出二维码（终端二维码字符或图片文件）+ 轮询
- desktop Tauri 设置页“扫码登录其他设备”按钮（可选，后续）

## 3. 与既有 SRP 的关系（不重复造轮子）

| 已有                                     | 复用方式                                                                                             |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `/api/v1/auth/challenge/verify` SRP 数学 | approve 阶段直接复用 verify，不新写 SRP                                                              |
| 15 分钟 bearer                           | 登录后 token 逻辑不变                                                                                |
| `/api/v1/pairing/*` 零账户配对句柄       | 设计借鉴其一次性句柄语义；若实现发现可直接复用 pairing mailbox，则优先复用（实现单决定，盯紧不扩面） |
| mobile `persona_remote_login` 桥         | 手机确认后直接调它，不改签名                                                                         |

## 4. 验收

1. 服务器 3 端点单测 + 真 TCP 往返（句柄 TTL/单次消费/拒绝路径/域名确认）
2. 威胁模型红线脚本：扫包抓包确认二维码无密码/token/verifier
3. 三端真机：桌面生成二维码→手机扫码→确认→桌面登录成功；拒绝/超时/重放路径各测一次
4. 证据落 `docs/acceptance-evidence/QR-LOGIN/`

## 5. 不做（本单）

- 不做“手机扫桌面网页二维码直接获得长期 token”（句柄只换 15 分钟 bearer）
- 不做免确认自动登录
- 不改既有 SRP 算法/参数
