> [English](https://github.com/cuihairu/persona/blob/main/docs/BRIDGE_PROTOCOL.md) | **中文**

# Persona 桥（Bridge）协议 v2

Persona Native Messaging 桥（Bridge）协议用于浏览器扩展与本地 CLI/Desktop 之间的安全通信。

## 概述

浏览器扩展通过 Chrome Native Messaging API 与本地运行的 `persona bridge` 进程通信。该协议支持：

- 状态查询（锁定/解锁状态）
- 自动填充建议获取
- 凭证填充请求
- TOTP 代码获取
- Passkey（WebAuthn）创建/断言/列表（v2 新增）
- 会话管理

## 传输层

### Native Messaging 帧格式

遵循 Chrome Native Messaging 标准：

```
[4 bytes: little-endian length][JSON payload]
```

- 长度字段为 32 位无符号整数（小端序）
- 最大消息大小：10MB（硬限制，超出返回 `invalid_frame_length`）
- 编码：UTF-8 JSON

## 消息结构

### 请求格式

```json
{
  "request_id": "uuid-v4",
  "type": "message_type",
  "payload": { ... },
  "auth": { ... }
}
```

| 字段         | 类型   | 必需 | 描述                             |
| ------------ | ------ | ---- | -------------------------------- |
| `request_id` | string | 否   | 用于关联请求/响应的唯一 ID       |
| `type`       | string | 是   | 消息类型                         |
| `payload`    | object | 否   | 类型相关的负载数据               |
| `auth`       | object | 否   | 消息认证（配对后，敏感操作必需） |

#### auth 字段（HMAC）

```json
{
  "session_id": "uuid-v4",
  "ts_ms": 1734660000000,
  "nonce": "uuid-v4",
  "signature": "base64url-no-pad"
}
```

| 字段         | 类型   | 必需 | 描述                                         |
| ------------ | ------ | ---- | -------------------------------------------- |
| `session_id` | string | 是   | 由 `hello_response` 下发的短期会话 ID        |
| `ts_ms`      | number | 是   | 客户端时间戳（毫秒），服务端用于限制重放窗口 |
| `nonce`      | string | 是   | 单次请求随机值                               |
| `signature`  | string | 是   | `HMAC-SHA256` 签名（base64url 无 padding）   |

### 响应格式

```json
{
  "request_id": "uuid-v4",
  "type": "response_type",
  "ok": true,
  "error": null,
  "payload": { ... }
}
```

| 字段         | 类型    | 必需 | 描述                      |
| ------------ | ------- | ---- | ------------------------- |
| `request_id` | string  | 否   | 对应请求的 ID             |
| `type`       | string  | 是   | 响应类型                  |
| `ok`         | boolean | 是   | 操作是否成功              |
| `error`      | string  | 否   | 错误描述（仅当 ok=false） |
| `payload`    | object  | 否   | 响应数据                  |

## 消息类型

### 1. hello - 握手

用于初始化会话并获取服务器能力。

**请求：**

```json
{
  "type": "hello",
  "payload": {
    "extension_id": "abcdefghijklmnopabcdefghijklmnop",
    "extension_version": "1.0.0",
    "protocol_version": 12,
    "client_instance_id": "uuid-v4"
  }
}
```

**响应：**

```json
{
  "type": "hello_response",
  "ok": true,
  "payload": {
    "server_version": "0.1.0",
    "protocol_version": 12,
    "capabilities": [
      "status",
      "pairing_request",
      "pairing_finalize",
      "get_suggestions",
      "request_fill",
      "get_totp",
      "copy",
      "get_item_detail",
      "set_favorite",
      "passkey_list",
      "passkey_create",
      "passkey_assert",
      "passkey_credential_provider_list",
      "passkey_credential_provider_assert",
      "find_for_save",
      "save_credential",
      "update_item",
      "create_item",
      "generate_password",
      "sync_connect",
      "account_login",
      "account_status",
      "account_logout",
      "sync_push_now",
      "sync_resolve_conflict",
      "health_scan",
      "get_autolock",
      "set_autolock",
      "lock_now",
      "check_breaches",
      "list_attachments",
      "download_attachment",
      "delete_attachment",
      "list_attachment_items",
      "list_items"
    ],
    "pairing_required": true,
    "paired": false,
    "session_id": null,
    "session_expires_at_ms": null,
    "connect_available": false,
    "connect_port": null
  }
}
```

> 备注：当已经完成配对时，`pairing_required=false` 且会返回 `session_id`（短期会话，默认 24h）。
> 服务器回自身支持的 `protocol_version`（当前 12，见 `cli/src/commands/bridge/mod.rs` hello 负载）；声明旧版本的扩展对不认识的新消息
> 会得到 `unknown_type`，向后兼容。
> `connect_available` / `connect_port`：本机 desktop/CLI Connect server 的探测
> 结果（读 `~/.persona/connect.port` 并探活 `/api/v1/connect/health`，可用 `PERSONA_CONNECT_PORT`
> 覆盖），用于解锁联动；无运行中的 server 时为 `false` / `null`。

### 2. pairing_request - 申请配对码

扩展向本地桥申请一次性配对码（需用户在终端批准）。

**请求：**

```json
{
  "type": "pairing_request",
  "payload": {
    "extension_id": "abcdefghijklmnopabcdefghijklmnop",
    "client_instance_id": "uuid-v4"
  }
}
```

**响应：**

```json
{
  "type": "pairing_response",
  "ok": true,
  "payload": {
    "code": "123-456",
    "expires_at_ms": 1734660600000,
    "approval_command": "persona bridge --approve-code 123-456"
  }
}
```

### 3. pairing_finalize - 完成配对

用户执行 `approval_command` 后，扩展提交配对码完成绑定并获取配对密钥与会话信息。

**请求：**

```json
{
  "type": "pairing_finalize",
  "payload": {
    "extension_id": "abcdefghijklmnopabcdefghijklmnop",
    "client_instance_id": "uuid-v4",
    "code": "123-456"
  }
}
```

**响应：**

```json
{
  "type": "pairing_finalize_response",
  "ok": true,
  "payload": {
    "paired": true,
    "pairing_key_b64": "base64url-no-pad",
    "session_id": "uuid-v4",
    "session_expires_at_ms": 1734746400000
  }
}
```

### 4. status - 状态查询

获取当前解锁状态和活动身份。

**请求：**

```json
{
  "type": "status",
  "payload": {}
}
```

**响应：**

```json
{
  "type": "status_response",
  "ok": true,
  "payload": {
    "locked": false,
    "active_identity": "uuid-v4"
  }
}
```

### 5. get_suggestions - 获取建议

根据当前页面 origin 获取匹配的凭证建议。

> 备注：建议默认基于当前 workspace 的 `active_identity_id` 过滤（可通过 `persona switch` 切换）。

**请求：**

```json
{
  "type": "get_suggestions",
  "payload": {
    "origin": "https://github.com",
    "form_type": "login",
    "host": "github.com",
    "cwd": "/home/user/projects/widgets"
  }
}
```

| 字段        | 必填 | 说明                                                                   |
| ----------- | ---- | ---------------------------------------------------------------------- |
| `origin`    | 是   | 页面 origin，解析出主机名做 URL 匹配与主机映射信号                     |
| `form_type` | 否   | `"login"`（默认）或 `"card"`                                           |
| `host`      | 否   | 显式主机信号（如页面在别的域表单里填充）；缺省用 origin 主机           |
| `cwd`       | 否   | 终端当前目录（桌面桥场景），用于仓库发现与仓库内映射；浏览器扩展不发送 |

`host`/`cwd` 均为可选扩展：不发送时行为与旧版完全一致（向后兼容）。

**响应：**

```json
{
  "type": "suggestions_response",
  "ok": true,
  "payload": {
    "suggesting_for": "github.com",
    "items": [
      {
        "item_id": "uuid-v4",
        "title": "GitHub (Work)",
        "username_hint": "user@example.com",
        "match_strength": 100,
        "credential_type": "password",
        "identity": "Work"
      }
    ],
    "context": {
      "identity": "OpenSource",
      "score": 1.0,
      "reason": "repo github.com/acme/widgets"
    }
  }
}
```

| 字段               | 说明                                                                                                 |
| ------------------ | ---------------------------------------------------------------------------------------------------- |
| `items[].identity` | 凭证所属分身名（2026-10 起恒携带，弹窗可据此标注条目）                                               |
| `context`          | 上下文层给出的分身级建议；无候选 / `PERSONA_NO_CONTEXT` 时整个字段缺省（旧消费者看到的仍是 v7 形态） |

**上下文感知（2026-10 起，阶段 4 桥半）：**

- `host`/`cwd` 信号经与 `persona suggest` **同一** core `suggest()` 打分（映射链
  `PERSONA_CONTEXT_OVERRIDE` > 仓库内 `.persona/context.toml` > 全局
  `~/.persona/context.toml` > 学习 > active），所有入口候选一致。
- 建议分身的凭证并入候选并排在最前（URL 匹配强度仍是同分身内排序依据）；
  **只建议不授权**——不切换 active 分身、不放宽任何填充授权门。
- 任何映射加载失败静默降级为无建议（设计 §10）。

| match_strength | 含义         |
| -------------- | ------------ |
| 100            | 精确域名匹配 |
| 90             | 子域名匹配   |
| 80             | 域名包含匹配 |
| 60             | 顶级域名匹配 |

**`form_type` 参数（2026-09 起）：**

- `"login"`（默认，缺省时回退）：返回 password/totp 建议并按 URL 匹配强度过滤。
- `"card"`：返回当前 workspace 的**全部 active BankCard**，不做 URL 过滤
  （卡没有规范归属站点，结账页因商户而异），`match_strength` 恒为 100，
  `credential_type` 为 `"bank_card"`，`username_hint` 为 `null`；由用户在
  弹窗里自行选择。上下文层建议分身的卡同样并入并排最前，`identity` 字段
  标注归属。

### 6. request_fill - 请求填充

请求特定凭证的实际值用于填充。

**请求：**

```json
{
  "type": "request_fill",
  "payload": {
    "origin": "https://github.com",
    "item_id": "uuid-v4",
    "user_gesture": true
  }
}
```

**响应：**

```json
{
  "type": "fill_response",
  "ok": true,
  "payload": {
    "username": "user@example.com",
    "password": "hunter2"
  }
}
```

**BankCard 填充（2026-09 起）：** BankCard 凭据也可 `request_fill`（需要
`user_gesture`；卡无 URL，不做 origin 绑定校验）。响应负载的 `card` 字段
仅在卡填充时出现，登录填充的响应形状不变：

```json
{
  "type": "fill_response",
  "ok": true,
  "payload": {
    "username": null,
    "password": null,
    "card": {
      "card_number": "4111 1111 1111 1111",
      "cardholder_name": "ALICE SMITH",
      "expiry_date": "12/29"
    }
  }
}
```

> 安全登记：**CVV 永远不出现在 `request_fill` 响应里。** fill 的去向是页面
> DOM 输入框，同页任意脚本可读；CVV 仅支持 `copy`（剪贴板路径），由用户
> 手动粘贴后自行清理剪贴板（桥接侧没有自动清除）。扩展侧同样不得把 CVV
> 注入页内元素。

**错误码：**

- `locked` - 保险库已锁定
- `not_found` - 凭证不存在
- `origin_mismatch` - 请求 origin 与凭证 URL 不匹配
- `user_confirmation_required` - 需要用户确认
- `authentication_failed` - 认证失败

### 7. get_totp - 获取 TOTP

获取关联凭证的当前 TOTP 代码。

> 注意：为了进行 Origin 绑定，TOTP 条目必须设置 URL（否则返回 `origin_binding_required`）。

**请求：**

```json
{
  "type": "get_totp",
  "payload": {
    "origin": "https://github.com",
    "item_id": "uuid-v4",
    "user_gesture": true
  }
}
```

**响应：**

```json
{
  "type": "totp_response",
  "ok": true,
  "payload": {
    "code": "123456",
    "remaining_seconds": 15,
    "period": 30
  }
}
```

### 8. copy - 复制到剪贴板

请求将特定字段复制到剪贴板（由 CLI/Desktop 执行）。

**请求：**

```json
{
  "type": "copy",
  "payload": {
    "origin": "https://github.com",
    "item_id": "uuid-v4",
    "field": "password",
    "user_gesture": true
  }
}
```

**响应：**

```json
{
  "type": "copy_response",
  "ok": true,
  "payload": {
    "copied": true
  }
}
```

> 剪贴板没有自动清除：字段复制后由用户自行清理（`clear_after_seconds`
> 恒不返回）。

**`field` 取值：** `username`、`password`、`totp`，以及 BankCard 的
`card_number` / `cardholder_name` / `expiry_date` / `cvv`（2026-09 起）。
卡字段要求凭据类型为 BankCard 且对应字段非空（空串返回 `not_found`）；
卡无 URL，origin 绑定对卡一律放行。

### 9. passkey_list - 列出 Passkey

列出某个 RP（relying party）下的 passkey 摘要（**不含任何密钥材料**，仅非敏感字段）。

**请求：**

```json
{
  "type": "passkey_list",
  "payload": {
    "origin": "https://example.com",
    "user_gesture": true,
    "rp_id": "example.com"
  }
}
```

> `rp_id` 缺省时按 origin 的 effective domain 推导；显式给出且与 origin 不符时返回 `passkey_rp_mismatch`。

**响应：**

```json
{
  "type": "passkey_list_response",
  "ok": true,
  "payload": {
    "rp_id": "example.com",
    "items": [
      {
        "id": "uuid-v4",
        "rp_id": "example.com",
        "user_name": "alice@example.com",
        "user_display_name": "Alice",
        "identity_name": "Personal",
        "created_at": 1730000000
      }
    ]
  }
}
```

### 10. passkey_create - 创建 Passkey

为当前 active identity 在指定 RP 下创建软件 passkey，返回注册产物（attestationObject）。

**请求：**

```json
{
  "type": "passkey_create",
  "payload": {
    "origin": "https://example.com",
    "user_gesture": true,
    "request_json": {
      "rp": { "id": "example.com", "name": "Example" },
      "user": {
        "id": "b64url-user-handle",
        "name": "alice@example.com",
        "displayName": "Alice"
      },
      "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
    },
    "client_data_json_b64": "b64url-clientDataJSON"
  }
}
```

约定：

- `request_json` 是 `PublicKeyCredentialCreationOptions` 的 JSON 形态，所有 `BufferSource` 字段（`user.id`、`challenge`、`excludeCredentials[].id`）已由扩展序列化为 base64url 字符串
- `pubKeyCredParams` 必须包含 `{type: "public-key", alg: -7}`（ES256），否则返回 `passkey_alg_unsupported`
- `rp.id` 缺省时取 origin 的 effective domain；与 origin 不符时返回 `passkey_rp_mismatch`
- `client_data_json_b64` 是扩展侧构造的原始 clientDataJSON 字节；core 只做 SHA-256 哈希入签，不重组
- 桥接会话刚通过主密码认证，因此落库的 `uv_initialized=true` 属实
- 未设置 active identity 时返回 `no_active_identity`

**响应：**

```json
{
  "type": "passkey_create_response",
  "ok": true,
  "payload": {
    "item_id": "uuid-v4",
    "credential_id_b64": "b64url",
    "attestation_object_b64": "b64url",
    "client_data_json_b64": "b64url（原样回传）",
    "transports": ["internal"]
  }
}
```

### 11. passkey_assert - Passkey 断言

用指定的 passkey 对 ceremony 签名（不允许静默选钥：`item_id` 必填）。

**请求：**

```json
{
  "type": "passkey_assert",
  "payload": {
    "origin": "https://example.com",
    "user_gesture": true,
    "item_id": "uuid-v4",
    "client_data_json_b64": "b64url-clientDataJSON",
    "user_verification": true
  }
}
```

约定：

- `item_id` 缺省直接拒绝——扩展侧的选择 UI 必须让用户显式点选，即使只有单个候选
- `user_verification` 缺省 `true`；扩展将 WebAuthn 的 `discouraged` 映射为 `false`
- passkey 不存在返回 `passkey_item_not_found`；属于其他 identity 返回 `wrong_identity`
- origin 与 rp_id 不符返回 `passkey_rp_mismatch`

**响应：**

```json
{
  "type": "passkey_assert_response",
  "ok": true,
  "payload": {
    "item_id": "uuid-v4",
    "credential_id_b64": "b64url",
    "authenticator_data_b64": "b64url",
    "signature_der_b64": "b64url",
    "user_handle_b64": "b64url"
  }
}
```

> 签名对象为 `authenticatorData ‖ SHA-256(clientDataJSON)`，签名算法 ES256，输出 DER 编码。

### 12. passkey_credential_provider_list - Provider 侧 Passkey 枚举

OS passkey provider（Phase 4：macOS AuthenticationServices / Windows Hello 插件）
的数据源消息：枚举本 origin 可用的 passkey 供系统选择 UI 展示。语义与校验链
与 `passkey_list`（§9）完全一致（origin↔rp_id 校验 + user gesture + HMAC），
仅消息名与审计口径不同。

**请求：**

```json
{
  "type": "passkey_credential_provider_list",
  "origin": "https://example.com",
  "user_gesture": true,
  "payload": { "rp_id": "example.com" }
}
```

**响应：** `passkey_credential_provider_list_response`，payload 形状同 §9
（`{items, rp_id}`，非敏感摘要，不含 key material）。

### 13. passkey_credential_provider_assert - Provider 代断言

OS provider 已在系统 UI 完成用户点选后代为执行断言。信任链与
`passkey_assert`（§11）完全一致：user gesture + 桌面审批闸门（op 名透传为
`passkey_credential_provider_assert`，弹窗 UI 可辨识来源）+ core 侧
origin↔rp_id 校验 + 敏感操作门禁。差异仅审计：`passkey_asserted` 事件携带
`via=os_provider` 元数据（扩展路径为 `via=extension`），provider 断言可独立追溯。

**请求 / 响应：** 形状同 §11；响应类型为
`passkey_credential_provider_assert_response`。

> v2 扩展对这两个新消息会得到 `unknown_type`（向后兼容）。

### 14. find_for_save - 保存前查重（协议 v4）

插件的保存/更新条在表单提交后调用：按 host + username 查既有同站同名
password 条目，决定条默认给「更新」还是「另存」。纯元数据（无任何密文/
密码材料），与 `get_suggestions` 同级——只需会话认证，不要求 user gesture。

**请求：**

```json
{
  "type": "find_for_save",
  "payload": {
    "origin": "https://example.com",
    "username": "bob@example.com"
  }
}
```

**响应：** `find_for_save_response`

```json
{
  "matches": [
    { "item_id": "…", "name": "Example Login", "username": "bob@example.com" }
  ]
}
```

匹配规则：password 类型 + `validate_origin_binding` + username trim 后
大小写不敏感全等。`validate_origin_binding` 对无 URL 条目直接放行
（不校验站点归属，仅靠 username 全等），因此**无 URL 条目同样参与匹配**
（已知行为：条目无法归属站点时只以 username 为准）。

### 15. save_credential - 保存 / 更新登录（协议 v4）

保存条上一次显式点击背后的写路径。`item_id` 缺省 = 新建（绑定请求 origin、
`SecurityLevel::High`、name 取 `name_hint` 否则 host、username 里的 email
同步进 payload 的 email 字段）；`item_id` 在 = 更新该条目的密码——**只替换
password 字段**，payload 其余（email、安全问题）原样保留；更新必须带明确的
item_id，没有「替用户挑一个覆盖」的路径。

**闸门**（与 passkey 写入同构）：user gesture 必需（保存条点击）→ 桌面审批
闸门（op=`credential_save`，auto/require/off 语义同上节）→ 活动身份校验
（新建必需；更新要求条目属于活动身份）→ origin 绑定校验（更新时条目有
URL 即强制 TLD+1 匹配）→ 审计 `bridge_save_credential`。

**请求：**

```json
{
  "type": "save_credential",
  "payload": {
    "origin": "https://example.com",
    "user_gesture": true,
    "item_id": "…（更新时；缺省 = 新建）",
    "username": "bob@example.com",
    "password": "…",
    "name_hint": "Example — Sign In"
  }
}
```

**响应：** `save_credential_response`

```json
{ "item_id": "…", "action": "created", "name": "Example Login" }
```

错误码：`user_gesture_required`、`invalid_payload`（空密码）、
`save_desktop_denied`、`no_active_identity`、`not_found`、
`unsupported_credential_type`、`wrong_identity`、`origin_mismatch`、
`locked` / `authentication_failed`。

扩展侧行为（参考实现见 `browser/chromium-extension/src/content.ts`）：表单提交
（真 `submit` 事件或 SPA 的提交按钮点击）后捕获字段 → 保存条给「保存 / 更新 /
此站永不 / 关闭」四选一，唯一一次显式点击才是 `user_gesture`。多数登录会跳转，
捕获到的提案暂存进 `chrome.storage.session`（内存区，不落盘），落地页在 2 分钟
内按**完全相同**的 origin 取回并重放保存条；关闭即丢弃暂存，「此站永不」按
origin 记进 storage。blocked / suspicious 域与填充同一道闸门——把密码写进钓鱼
站和填进去一样有害。

### 16. generate_password - 密码生成（协议 v5）

纯计算消息：不读写保险库，只需会话认证，不要求 user gesture。

**请求：**

```json
{
  "type": "generate_password",
  "payload": {
    "length": 16,
    "include_lowercase": true,
    "include_uppercase": true,
    "include_digits": true,
    "include_symbols": true,
    "pronounceable": false,
    "words": null
  }
}
```

- 全部字段可缺省：`length` 默认 16，四个字符集默认全开，`pronounceable` 默认 false
- `words`（Diceware 词数，3–10）给出时覆盖 `length` 与字符集设置
- 校验失败（`length` 越界、`words` 越界、非 words 模式下未启用任何字符集）返回 `invalid_payload`

**响应：** `generate_password_response`

```json
{ "password": "…" }
```

生成失败返回 `generation_failed`。

### 17. sync_connect - 云端同步引导（协议 v6）

把本地同步配置交给扩展：桥发放 `(server_url, token, device_id, group_key)` 四件套，
扩展随后**HTTP 直连**同步服务器的 `/api/v1/sync/*` 拉取/解密云端保险库——数据面
出 native messaging 桥，桥只做认证与密钥交接（M5 批1）。

零知识不变式不受影响：token 与 group key 只进扩展的 `chrome.storage.session`
（内存区，浏览器关闭即失）；桥读的是 OS keyring（`persona-sync` / `persona-device`，
与桌面同条目）与 workspace settings 里的服务器 URL，全程不解密任何条目。

**请求：**

```json
{
  "type": "sync_connect",
  "payload": {
    "user_gesture": true
  }
}
```

- 三重门禁：配对会话 HMAC + `user_gesture: true`（缺省 → `user_gesture_required`，
  本消息交出保险库解密钥，必须显式点击触发）+ 会话必需（未配对 → `pairing_required`）
- 门禁顺序：先会话认证，后 payload 解析，再 gesture 检查

**响应：** `sync_connect_response`

```json
{
  "server_url": "https://sync.example.com",
  "token": "…",
  "device_id": "…",
  "device_name": "…",
  "group_key_hex": "…64 hex chars…"
}
```

- `group_key_hex`：同步组的 group key（64 位十六进制，与桌面 sync_group_store 同编码）
- token 来自 OS keyring；device 身份来自 `persona-device` 条目

**错误码（v6 新增）：**

| 错误码                    | 触发条件                                                          |
| ------------------------- | ----------------------------------------------------------------- |
| `sync_not_configured`     | keyring 无 sync token / 无 workspace / 服务器 URL 为空 / 配置非法 |
| `sync_not_joined`         | keyring 无设备身份（该保险库尚未加入同步）                        |
| `sync_not_authorized`     | 信封表里没有本机设备（待管理员授权，fail-closed）                 |
| `sync_group_key_failed`   | 本机 group key 信封拆封失败                                       |
| `sync_identity_corrupted` | 存储的设备身份不可读                                              |
| `sync_server_unreachable` | `group_keys()` 远端调用失败                                       |

### 18. account_login / account_status / account_logout - 账号域三件套（协议 v7）

扩展经本地桥登录/查询/登出**账号域**会话（M5 批2）：SRP 数学（Argon2id 预
hash、M1 推导、M2 核验）全在宿主 Rust 侧（core `AccountsApi::srp_login` 编排），
口令与 premaster 不出编排模块。令牌直写 OS keyring（`persona-account` 条目，
键 = vault db_path，与桌面 token_store 同名同键）——**令牌本体不过桥协议**，
扩展只见有效期与会话指纹。服务器 URL 复用 vault settings 的 sync 配置
（与 §17 同一读取口径）。

**account_login 请求：**

```json
{
  "type": "account_login",
  "payload": {
    "account_id": "acct-…",
    "password": "…",
    "device_name": "browser-extension",
    "user_gesture": true
  }
}
```

- 门禁：配对会话 HMAC + `user_gesture`（口令换令牌，敏感操作）
- 响应 `account_login_response`：`{ "expires_in_secs": 900, "session_key_fingerprint": "…hex…" }`
- 失败分类：`sync_not_configured`（服务器 URL 未配置）、`account_not_configured`
  （URL 非法）、`account_login_failed`（SRP 编排失败，含服务器拒绝）、
  `account_keyring_unavailable`（令牌落 keyring 失败——登录成功也不交付，
  fail-closed）

**account_status 请求：** `{}`（需配对会话，无 gesture 要求——只报在场与否）

- 响应 `account_status_response`：`{ "has_session": true, "server_configured": true }`

**account_logout 请求：**

```json
{
  "type": "account_logout",
  "payload": { "account_id": "acct-…", "user_gesture": true }
}
```

- 门禁：配对会话 HMAC + `user_gesture`
- 语义与桌面 `account_sign_out` 同口径：无令牌 = 幂等成功
  （`revoked_on_server: false`）；有令牌则 best-effort 吊销服务器会话
  （`DELETE /accounts/{id}/sessions/{token}`），**本地令牌照删不因服务器
  失联卡死**，`revoked_on_server` 如实反映吊销结果
- 响应 `account_logout_response`：`{ "revoked_on_server": false }`

### 19. sync_push_now - 立即同步（协议 v7）

云端写路径（M5 批3）：宿主开 `SyncSession` 跑 backfill → pull →
materialize → push 周期，把主库（含经 `save_credential` 落库的扩展侧写入）
推上云。与桌面 `sync_now` 同一 core 编排；差异：

- master 密钥来自桥锁态（`PERSONA_MASTER_PASSWORD`），锁定 → `locked:`
- **不挂捕获缝**——桥一请求一进程，缝随进程消亡；请求之外经桥落库的
  写入由下一轮 `backfill_existing` 幂等补齐

**请求：**

```json
{
  "type": "sync_push_now",
  "payload": { "user_gesture": true }
}
```

- 门禁：配对会话 HMAC + `user_gesture`（写路径推云）
- 响应 `sync_push_now_response`（与 core `SyncNowReport` 同字段的计数汇总）：

```json
{
  "pulled": 0,
  "materialized": 0,
  "conflicts": 0,
  "pending_identity": 0,
  "pushed": 3,
  "backfilled": 0
}
```

- 失败分类：`sync_not_configured` / `sync_not_joined` /
  `sync_identity_corrupted`（配置段，先于解锁）、`sync_session_failed`
  （信封拆封/装配失败）、`sync_cycle_failed`（backfill 或周期失败）、
  `locked:`（桥锁态无主密码）

### 20. sync_resolve_conflict - 冲突裁决（协议 v7）

真冲突（同条目、lamport 相等、device_id 不同的并发双版本）的裁决入口
（M5 批4）：采纳 `adopt_op_id` 指向的并发副本，其内容覆盖保险库中的当前
胜者，其余副本淘汰出视图。与桌面 `SyncConflictsModal` 走同一 core 编排
（`SyncSession::resolve_conflict`，先主库后 oplog）。

**请求：**

```json
{
  "type": "sync_resolve_conflict",
  "payload": {
    "item_id": "018f3c2a-…",
    "adopt_op_id": "018f3c2b-…",
    "user_gesture": true
  }
}
```

- 门禁：配对会话 HMAC + `user_gesture`（裁决覆写败选副本，不可静默）
- 校验顺序：`item_id` / `adopt_op_id` 必须是合法 UUID（`invalid_payload:`），
  先于任何配置/解锁检查
- 响应 `sync_resolve_conflict_response`：`{ "resolved": true }`
- 失败分类：`sync_not_configured` / `sync_not_joined` /
  `sync_identity_corrupted`（配置段，先于解锁）、`sync_session_failed`
  （装配失败）、`sync_resolve_failed`（采纳的副本不存在——多半已被
  别处裁决，或非 Credential kind）、`locked:`

### 21. health_scan - 保险库健康扫描（协议 v8）

对已解锁的保险库运行核心 Watchtower 规则引擎，返回分桶的、**仅元数据**
的报告（与 CLI `persona watchtower`、桌面端 `health_scan` 命令同一引擎）。
解密后的秘密材料从不离开宿主侧的扫描栈帧；应答只携带条目 id、显示名与
问题事实。桥路径不做泄露库比对（那是联网调用，宿主不代发）：
`breach_status` 恒为 `"skipped"`。

**请求：**

```json
{
  "type": "health_scan",
  "payload": {}
}
```

- 门禁：成对会话 HMAC（会话认证，**不**要求 user_gesture——只读、应答
  无秘密，与 `get_suggestions` 同类）
- 要求保险库已解锁：锁定态报 `locked:`（桥的锁状态来自
  `PERSONA_MASTER_PASSWORD`）
- 应答 `health_scan_response`：

```json
{
  "scanned_at": "2026-11-28T00:00:00+00:00",
  "total_credentials": 12,
  "weak": [
    {
      "item_id": "018f…",
      "name": "Repo admin",
      "severity": "high",
      "detail": "password scores 0/4",
      "score": 0
    }
  ],
  "reused": [
    {
      "item_id": "018f…",
      "name": "Repo admin",
      "severity": "high",
      "detail": "shared by 2 credentials",
      "group_size": 2
    }
  ],
  "no_totp": [
    {
      "item_id": "018f…",
      "name": "Repo admin",
      "severity": "low",
      "detail": "github.com offers two-factor authentication",
      "site": "github.com"
    }
  ],
  "stale": [
    {
      "item_id": "018f…",
      "name": "Old portal",
      "severity": "low",
      "detail": "unchanged for 400 days",
      "days": 400
    }
  ],
  "counts": { "high": 4, "medium": 0, "low": 3 },
  "breach_status": "skipped"
}
```

- 分桶规则：`weak` = zxcvbn 分低于阈值（默认 <3）；`reused` = 同一明文
  秘密被多于一条凭据共享（每成员一条，`group_size` = 组大小）；`no_totp`
  = 目录站（2fa.directory 离线子集）上的登录没有 TOTP 类凭据覆盖该站；
  `stale` = 超过陈旧窗口（默认 365 天）未更新。过期/泄露类发现只进
  `counts`，无独立桶。
- 宿主每次扫描写一条聚合的 `SecurityScanPerformed` 审计。

### 22. list_items - 本地库列表（协议 v11）

popup 的本地保险库面：活动身份条目的仅元数据行，直接出自本地库——无需 Connect server
即可工作的列表源。会话认证，不设 gesture 门（与 `get_suggestions` 同门类）；锁定库拒绝
（`locked:`）。行内永不携带秘密材料——密码/TOTP 码留在 `copy` / `get_totp` /
`get_item_detail` 后面。

**请求：**

```json
{
  "type": "list_items",
  "payload": { "query": "github" }
}
```

| 字段    | 必填 | 含义                                              |
| ------- | ---- | ------------------------------------------------- |
| `query` | 否   | name + username 不区分大小写子串过滤；缺省 = 全部 |

**响应：** `list_items_response`

```json
{
  "type": "list_items_response",
  "ok": true,
  "payload": {
    "items": [
      {
        "item_id": "uuid",
        "name": "GitHub",
        "credential_type": "password",
        "username_hint": "octo@example.com",
        "url": "https://github.com",
        "is_favorite": false,
        "has_totp": false,
        "updated_at": "2026-12-02T04:00:00Z"
      }
    ],
    "total": 123,
    "truncated": false
  }
}
```

- 行按最新优先排序（`updated_at`）；`username_hint` / `url` 为空时省略。
- 圈定活动身份；无活动身份时列出全库。
- host 在 500 行处停手并置 `truncated: true`（`total` 仍报全量）：Chrome native messaging
  帧封顶 1 MB，元数据行约 200 B，封顶保留一个数量级余量。`query` 是大库导航的预期入口；
  分页推迟到真实库撞顶再做。
- 审计：`bridge_list_items`（元数据级，无秘密暴露）。

### 23. list_deleted / restore_trashed / purge_trashed - 回收站栏（协议 v12）

弹窗回收站面（EXT-1P-066/067）：活动身份软删条目的仅元数据列表、恢复与永久删除。

软删语义（ORG-004 / DR-11）：移入回收站保留凭证行与其加密载荷，恢复按字节级还原条目；
全部正常读取面（列表 / 搜索 / 建议 / 填充）排除标记行。同步 op 为保留载荷且带
`deleted_at` 的 `put`，后续更高 lamport 的无标记 `put` 可在每台设备恢复条目——
包括从未见过删除的设备。purge 写入硬墓碑（`op: delete`）并物理删除行、附件与
保留载荷，使密文不可恢复，墓碑继续阻止离线旧版本复活。

`list_deleted` 会话鉴权、无手势门（与 `list_items` 同级）；锁定库拒绝（`locked:`）。
行仅载元数据——还原内容只从设备上的加密条目行回来，绝不跨此消息。

**请求：**

```json
{
  "type": "list_deleted",
  "payload": { "query": "github" }
}
```

**响应：** `list_deleted_response`

```json
{
  "type": "list_deleted_response",
  "ok": true,
  "payload": {
    "items": [
      {
        "item_id": "uuid",
        "name": "GitHub",
        "credential_type": "password",
        "deleted_at": "2026-12-20T10:15:00Z",
        "updated_at": "2026-12-19T08:00:00Z"
      }
    ],
    "total": 1,
    "truncated": false
  }
}
```

`restore_trashed` / `purge_trashed` 为写路径：会话 + 用户手势门（与 `set_favorite` 同级），
且条目须属活动身份（否则 `wrong_identity:`）。

**请求：**

```json
{
  "type": "restore_trashed",
  "payload": { "item_id": "uuid", "user_gesture": true }
}
```

**响应：** `restore_trashed_response` `{ "item_id": "...", "restored": true }`，
`purge_trashed_response` `{ "item_id": "...", "purged": true }`。

- 幂等：同一 id 的重复 `restore_trashed` / `purge_trashed` 以 `not_in_trash:` 拒绝，
  而非重复写；响应字段记录成功那次调用的结果。
- 圈定活动身份；无活动身份时列出全库回收站。
- 回收站列表是唯一包含软删行的列表——`list_items` 与建议/填充面排除它们。

## 安全机制

### Origin 绑定

所有涉及敏感数据的请求必须包含 `origin` 字段：

1. 扩展从 `window.location.origin` 获取当前页面 origin
2. CLI 验证 origin 与凭证 URL（或 passkey 的 rp_id）是否匹配
3. 不匹配时返回 `origin_mismatch`（凭证类）或 `passkey_rp_mismatch`（passkey 类）错误

### User Gesture 要求

`request_fill` / `get_totp` / `copy` / `passkey_*` / `save_credential` / `sync_connect` / `account_login` / `account_logout` / `sync_push_now` / `sync_resolve_conflict` 操作要求：

1. 必须由用户明确操作触发（点击、键盘快捷键）
2. 请求中应包含 `user_gesture: true` 表示这是用户主动操作（passkey 由扩展在 MAIN world 拦截点同步读取 `navigator.userActivation.isActive`）
3. CLI 可配置对未确认的请求要求桌面通知确认（见下节）

### 桌面审批（Passkey 确认闸门）

`passkey_create` / `passkey_assert` / `passkey_credential_provider_assert`
（§13）/ `credential_save`（§15）在桌面应用运行时可要求第二道确认——独立于扩展的
user gesture 自报，扩展被攻破也无法静默签名或写入（威胁模型见 `PASSKEYS_DESIGN.md` §10）。

**传输**：bridge（每个请求的短命进程）作为客户端连接 Unix domain socket
`<agent state dir>/passkey-approval.sock`（默认 `~/.persona/passkey-approval.sock`，
可用 `PERSONA_PASSKEY_APPROVAL_SOCKET` 覆盖；权限 0600）。一请求一连接、JSON 行协议：

请求（bridge → 桌面）：

```json
{
  "v": 1,
  "op": "passkey_assert",
  "rp_id": "github.com",
  "origin": "https://github.com",
  "user_name": "alice",
  "item_id": "<uuid>"
}
```

- `op` 白名单：`passkey_create` / `passkey_assert` /
  `passkey_credential_provider_assert` / `credential_save`；`passkey_list`
  非敏感不走审批（在白名单外，收到也按 `unsupported` 拒绝）

响应（桌面 → bridge）：

```json
{"approved":true}
{"approved":false,"reason":"denied"}
```

- `reason` 取值：`denied`（用户/前端拒绝）、`timeout`（桌面 120s 无应答；bridge 侧
  150s 兜底断开）、`locked`（桌面已锁定，直接拒绝不弹窗）、`unsupported`（坏 JSON /
  未知版本 / 未知 op）

**开关** `PERSONA_BRIDGE_DESKTOP_APPROVAL`（默认 `auto`）：

| 值        | 行为                                                                           |
| --------- | ------------------------------------------------------------------------------ |
| `auto`    | socket 存在 → 必须桌面批准；桌面未运行/连接失败 → 现有行为（gesture 闸门照旧） |
| `require` | 策略强制：socket 不在也拒绝该 passkey 请求（fail closed）                      |
| `off`     | 永不询问                                                                       |

拒绝/不可达时 bridge 对该请求返回错误，错误码前缀随 op 不同：
`passkey_desktop_denied: <op> rejected by desktop approval (<reason>)`、
`save_desktop_denied: ...`（保存路径）、
`passkey_desktop_approval_required: ...`（`require` 模式下桌面不可达）。

此协议是本地实现细节，不占用桥接协议版本号（`protocol_version` 由 hello
响应承载，当前 5；下一版方向见 `CLIENT_COMMUNICATION_ARCHITECTURE.md`）。

### 会话管理（可选）

当 `pairing_required: true` 时（默认开启，可用 `PERSONA_BRIDGE_REQUIRE_PAIRING=0` 关闭）：

1. 扩展首次连接时需要完成配对流程（`pairing_request` → 用户批准 → `pairing_finalize`）
2. 配对成功后生成配对密钥（扩展本地保存），并下发短期会话（默认 24 小时）
3. 对于敏感操作（建议/填充/TOTP/复制），扩展必须携带 `auth`（HMAC）字段
4. 本地桥持久化配对状态到 `~/.persona/bridge/state.json`（可通过 `--state-dir` 覆盖）

#### HMAC 签名输入

对每个需认证的请求，计算：

```
<type>\n<request_id>\n<payload_json>\n<session_id>\n<ts_ms>\n<nonce>
```

- `payload_json` 使用“键排序后的 JSON”序列化（canonical JSON）
- `signature = base64url_no_pad(HMAC_SHA256(pairing_key, signing_input))`

### 敏感操作确认

以下策略键为**计划中，当前未实现**（bridge/CLI 尚无任何配置读取，也不会
据此改变行为）：

- `confirm_on_unknown_origin` - 未知域名首次请求（未实现）
- `confirm_on_fill` - 每次填充都需确认（未实现）
- `require_biometric` - 敏感操作需要生物识别（未实现）

当前实际生效的确认手段是 user gesture 闸门 + 桌面审批闸门（见上节）。

## 审计日志

桥接会话的敏感操作以结构化日志事件记录（Tracing，落到桥接进程日志），
事件名清单：

- `bridge_fill_success` - 凭据填充成功
- `bridge_totp_success` - TOTP 生成
- `bridge_copy_success` - 剪贴板复制
- `bridge_save_credential` - 保存/更新登录
- `bridge_passkey_create` / `bridge_passkey_assert` - passkey 写入/断言
- `bridge_generate_password` - 密码生成
- `bridge_passkey_list` - passkey 枚举（**debug 级**，默认 info 级别不输出）

不是"所有操作默认记录"：`passkey_list` 只在 debug 级可见，且记录的是
日志事件而非数据库 `audit_log` 表。

```json
{
  "timestamp": "2025-01-15T10:30:00Z",
  "event": "bridge_fill_success",
  "origin": "https://github.com",
  "item_id": "uuid-v4",
  "result": "success",
  "extension_id": "chrome-extension://xxx"
}
```

## 错误处理

### 通用错误响应

```json
{
  "type": "error",
  "ok": false,
  "error": "error_code: Human readable message",
  "payload": null
}
```

### 错误码列表

| 错误码                              | 描述                                           |
| ----------------------------------- | ---------------------------------------------- |
| `invalid_json`                      | JSON 解析失败                                  |
| `unknown_type`                      | 未知的消息类型                                 |
| `locked`                            | 保险库已锁定，需要解锁                         |
| `not_found`                         | 请求的资源不存在                               |
| `origin_mismatch`                   | Origin 不匹配                                  |
| `origin_binding_required`           | 条目未设置 URL，无法进行 Origin 绑定           |
| `authentication_failed`             | 认证失败                                       |
| `wrong_identity`                    | 当前 active identity 不匹配                    |
| `user_confirmation_required`        | 需要用户确认                                   |
| `session_expired`                   | 会话已过期                                     |
| `user_gesture_required`             | 缺少用户手势（v2）                             |
| `no_active_identity`                | 未设置 active identity（v2）                   |
| `passkey_rp_mismatch`               | origin 与 passkey 的 rp_id 不符（v2）          |
| `passkey_alg_unsupported`           | pubKeyCredParams 不含 ES256（v2）              |
| `passkey_item_not_found`            | 指定的 passkey 不存在（v2）                    |
| `passkey_origin_mismatch`           | passkey origin 校验失败（预留）（v2）          |
| `passkey_desktop_denied`            | passkey 创建/断言被桌面审批拒绝                |
| `passkey_desktop_approval_required` | `require` 模式下桌面审批不可达                 |
| `save_desktop_denied`               | 保存/更新被桌面审批拒绝（v4）                  |
| `unsupported_credential_type`       | 条目类型不支持该操作                           |
| `invalid_payload`                   | payload 校验失败（如空密码）                   |
| `invalid_request`                   | 参数校验失败（bridge.rs:1297/1300）            |
| `passkey_assert_failed`             | passkey 断言编排失败（bridge.rs:1336）         |
| `sync_not_configured`               | 同步未配置（token/URL/workspace 缺失）（v6）   |
| `sync_not_joined`                   | 保险库尚未加入同步（v6）                       |
| `sync_not_authorized`               | 设备尚无 group key 信封（待授权）（v6）        |
| `sync_group_key_failed`             | group key 信封拆封失败（v6）                   |
| `sync_identity_corrupted`           | 设备身份不可读（v6）                           |
| `sync_server_unreachable`           | 同步服务器不可达（v6）                         |
| `account_not_configured`            | 账号服务器 URL 非法（v7）                      |
| `account_login_failed`              | SRP 登录编排失败（含服务器拒绝）（v7）         |
| `account_keyring_unavailable`       | 账号令牌 keyring 读写失败（v7）                |
| `sync_session_failed`               | 同步会话装配失败（信封/授权）（v7）            |
| `sync_cycle_failed`                 | 同步周期失败（backfill/cycle）（v7）           |
| `sync_resolve_failed`               | 冲突裁决失败（副本不存在/非 Credential）（v7） |

## 配置

### 环境变量

| 变量                              | 描述                                    | 默认值                     |
| --------------------------------- | --------------------------------------- | -------------------------- |
| `PERSONA_MASTER_PASSWORD`         | 主密码（自动化场景）                    | -                          |
| `PERSONA_DB_PATH`                 | 数据库路径                              | `~/.persona/identities.db` |
| `PERSONA_BRIDGE_STATE_DIR`        | Bridge 状态目录（pairing/session）      | `~/.persona/bridge`        |
| `PERSONA_BRIDGE_REQUIRE_PAIRING`  | 是否强制 pairing + HMAC                 | `true`                     |
| `PERSONA_BRIDGE_REQUIRE_GESTURE`  | 是否强制 user_gesture（fill/totp/copy） | `true`                     |
| `PERSONA_BRIDGE_AUTH_MAX_SKEW_MS` | HMAC 时间戳最大偏移（防重放）           | `300000`                   |

### CLI 参数

```bash
persona bridge [OPTIONS]

OPTIONS:
    --db-path <PATH>    指定数据库路径
    --approve-code <C>  批准配对码（执行后退出）
    --state-dir <PATH>  配对状态目录（默认 ~/.persona/bridge）
```

## Native Host Manifest

### macOS

位置（按浏览器）：

- Chrome: `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.persona.native.json`
- Chromium: `~/Library/Application Support/Chromium/NativeMessagingHosts/com.persona.native.json`
- Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.persona.native.json`
- Edge: `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.persona.native.json`

```json
{
  "name": "com.persona.native",
  "description": "Persona Password Manager Bridge",
  "path": "~/.persona/bin/persona-bridge",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://ihbknafdcphgaliaejkicmhpacbnkiio/",
    "chrome-extension://YOUR_EXTENSION_ID/"
  ]
}
```

> `allowed_origins` 列出 host 信任的全部扩展 ID。ID 有两个来源：CRX 发布版钉在
> `ihbknafdcphgaliaejkicmhpacbnkiio`（由 `packaging/extension/persona-crx.pem` 保证），
> unpacked/开发加载则派生各自的路径哈希 ID。两者都要列——安装脚本
> （`scripts/native-messaging/install-native-host.*`）会自动带上。

### Linux

位置（按浏览器）：

- Chrome: `~/.config/google-chrome/NativeMessagingHosts/com.persona.native.json`
- Chromium: `~/.config/chromium/NativeMessagingHosts/com.persona.native.json`
- Brave: `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.persona.native.json`
- Edge: `~/.config/microsoft-edge/NativeMessagingHosts/com.persona.native.json`

manifest 结构同上。

### Windows

注册表键（默认值为 manifest 文件路径）：

`HKEY_CURRENT_USER\Software\Google\Chrome\NativeMessagingHosts\com.persona.native`

示例默认值：

`C:\Users\<YOU>\AppData\Local\Persona\native-messaging\com.persona.native.json`

manifest 文件内容示例：

```json
{
  "name": "com.persona.native",
  "description": "Persona Password Manager Bridge",
  "path": "C:\\Program Files\\Persona\\persona.exe",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://ihbknafdcphgaliaejkicmhpacbnkiio/",
    "chrome-extension://YOUR_EXTENSION_ID/"
  ]
}
```

## 版本兼容性

| 协议版本 | CLI 版本 | 功能                                                                                                                                                        |
| -------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1        | 0.1.0+   | hello/status/pairing_request/pairing_finalize + HMAC auth + get_suggestions/request_fill/get_totp/copy                                                      |
| 2        | 0.1.0+   | v1 全部 + passkey_list/passkey_create/passkey_assert（软件 passkey 轨道）                                                                                   |
| 3        | 0.1.0+   | v2 全部 + passkey_credential_provider_list/assert（OS provider 数据源/代断言，P4.1/P4.4）                                                                   |
| 4        | 0.1.0+   | v3 全部 + find_for_save/save_credential（保险库写路径：保存/更新登录，§14/§15）                                                                             |
| 5        | 0.1.0+   | v4 全部 + generate_password（密码生成，§16）+ hello 响应携带 connect_available/connect_port                                                                 |
| 6        | 0.1.0+   | v5 全部 + sync_connect（云端同步引导，§17）：扩展经桥取连接参数后 HTTP 直连数据面                                                                           |
| 7        | 0.1.0+   | v6 全部 + account_login/status/logout（账号域三件套，§18）+ sync_push_now（立即同步，§19）+ sync_resolve_conflict（冲突裁决，§20）：令牌只落 keyring 不过桥 |
| 8        | 0.1.0+   | v7 全部 + health_scan（保险库健康扫描，§21）：分桶仅元数据 Watchtower 报告，仅离线规则（`breach_status: skipped`）                                          |
| 9        | 0.1.0+   | v8 全部 + get_item_detail（popup 详情面：分种类详情块，含卡片/身份/安全笔记/API key/SSH key）                                                               |
| 10       | 0.1.0+   | v9 全部 + update_item（popup 编辑面，按种类保并块）+ create_item（popup 新建面，任意库种类）                                                                |
| 11       | 0.1.0+   | v10 全部 + list_items（popup 本地库面：无需 Connect server 的仅元数据列表，§22）                                                                            |
| 12       | 0.1.0+   | v11 全部 + list_deleted / restore_trashed / purge_trashed（popup 回收站栏：软删列表、恢复、永久删除，§23）                                                     |

> v2 起未改变帧格式与 HMAC 签名规则，只是新增消息类型并升级 `protocol_version`；旧扩展对桥接发送的未知消息仍会得到 `unknown_type`，向后兼容。

## 安装脚本

- macOS / Linux: `scripts/native-messaging/install-native-host.sh <EXTENSION_ID>[,<EXTENSION_ID2>...]`
- Windows: `scripts/native-messaging/install-native-host.ps1 -ExtensionId <EXTENSION_ID>[,<EXTENSION_ID2>...]`

接受一个或多个扩展 ID（逗号/分号/空格分隔）。CRX 钉住的 ID
（`ihbknafdcphgaliaejkicmhpacbnkiio`）会自动并入——unpacked/开发加载传自己的路径哈希 ID，
一份 manifest 同时信任两种安装形态（见上方 Native Host Manifest 节）。

### Safari 传输映射（协议同份，宿主端待实机）

Safari Web Extension 没有 NMH stdio 通道：`browser.runtime.sendNativeMessage(<app
bundle id>, …)` 把同一份 JSON 报文交给宿主 app 的 `SafariWebExtensionHandler`，
由宿主进程代为拉起 `persona bridge`（一请求一进程语义不变，桥协议层零改动）。
扩展侧已按 `browser` 优先/`chrome` 兜底做传输 shim 并可用 `setNativeHost(bundleId)`
注入宿主包名；Swift 宿主端（报文 → `persona bridge` 子进程封装）依赖 macOS/Xcode，
挂起待实机批次（见 `browser/safari-extension/README.md`）。

## 参考

- [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [1Password 浏览器扩展架构](https://support.1password.com/getting-started-browser/)
