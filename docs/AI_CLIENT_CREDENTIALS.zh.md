# AI 客户端凭据

> 产品边界：Persona 的核心是密码、密钥和数字身份的安全管理。客户端启动注入、SSH 配置生成和浏览器自动填写都只是这些身份凭据的受控使用入口；它们不应演变成独立的通用自动化平台，也不应绕开保险库、身份选择、授权和审计语义。

Persona 的保险库继续管理 API Key，客户端启动时按用户指定的身份和凭据引用取值。身份与凭据引用是配置的事实来源；Profile 只记录怎样把选定凭据交给客户端。明文只注入本次子进程环境，不写入 shell 历史或配置文件。凭据解密沿用 Core 的审计与交互验证。

```powershell
persona ai run --env OPENAI_API_KEY=work/OpenAI/api_key -- codex
persona ai run --env ANTHROPIC_API_KEY=personal/Claude/api_key -- claude
```

可以重复 `--env NAME=IDENTITY/ITEM/api_key` 传入多个变量。普通 AI 注入只接受没有附加秘密字段的 API Key 条目，变量名须以 `_API_KEY` 或 `_API_TOKEN` 结尾。带 OAuth 刷新材料或其他附加秘密的凭据需使用专用配置入口。身份和条目段都接受名称或 UUID，建议使用 UUID 避免重命名后失效。凭据名在身份内必须唯一。身份或条目停用、引用无效或解锁失败时不启动客户端。

稳定引用示例：`persona ai run --env OPENAI_API_KEY=<identity-uuid>/<credential-uuid>/api_key -- codex`。可用 `persona credential list --identity <name> --format json` 查看条目 ID 与所属身份 ID；`persona credential show --id <credential-uuid>` 也会显示这两个 ID。

常用配置可保存在 `~/.persona/ai-profiles.toml`，其中只保存凭据引用和非秘密设置：

```toml
[profiles.work]
provider = "openai-compatible"
credential = "work/Company AI/api_key"
api_key_env = "OPENAI_API_KEY"
base_url = "https://ai.example.com/v1"
base_url_env = "OPENAI_BASE_URL"
model = "coding"
model_env = "OPENAI_MODEL"
plan = "Team"
renewal_date = "2027-01-15"

[profiles.personal]
provider = "anthropic"
credential = "personal/Claude/api_key"
api_key_env = "ANTHROPIC_API_KEY"
model = "claude-sonnet"
model_env = "ANTHROPIC_MODEL"
plan = "Pro"
renewal_date = "2027-01-20"
```

可选字段 `executable` 用绝对路径指定可信客户端。例如，在 Windows 下可写 `executable = 'C:\Tools\client.exe'`。启用后，运行命令也需给出同一程序的绝对路径。Persona 在访问密码箱前解析并核对路径。该检查不校验二进制签名，配置文件和安装目录仍需由可信用户维护。省略此字段时保留原来的命令解析行为。

自定义服务地址必须同时设置 `base_url` 和 `base_url_env`。启动时会清除继承的常见服务地址变量（包括 `OPENAI_BASE_URL` 和 `ANTHROPIC_BASE_URL`），再写入本次配置。依赖 shell 指定网关的用户需将网关移入 Profile。客户端自己的配置文件和命令行参数仍可能影响实际目标，请核对客户端及其设置。已过期的普通 API Key 不会注入子进程。

用 `persona ai profiles` 查看配置，用 `persona ai run --profile work -- codex` 运行客户端。API Key 变量必须以 `_API_KEY` 或 `_API_TOKEN` 结尾。Profile 会清除子进程继承来的常见模型服务密钥变量，再注入指定身份的密钥，减少 shell 中其他账号凭据串用。ChatGPT 套餐 Profile 还会清除 Codex API key/access token 和 OpenAI workload identity 变量，确保本次子进程使用所选 Persona 凭据。

此命令支持用户管理的 API Key 和兼容环境变量的客户端。套餐和续订日期是用户维护的备注，Persona 不会声称已从服务商核验。OpenAI 已为符合条件的开源客户端提供官方 Sign in with ChatGPT 流程；Persona CLI 支持把这项独立授权保存到用户选定的 Persona 身份，并为 Codex app-server 注入短期访问令牌。其他厂商的网页登录套餐尚不能据此转换成 API 权益。不要把 API Key 写进仓库文件或将该命令用于不受信任的 Codex 可执行文件。

订阅凭据只在服务商允许的授权边界内接入：Anthropic 将 Claude 套餐 OAuth 限定于 Claude Code 和其他 Anthropic 原生应用，并禁止第三方收集、保存或中转 Claude 登录凭据；Google Gemini CLI 明确禁止第三方复用其 OAuth，建议第三方编码工具使用 Vertex AI 或 Google AI Studio API Key。因此 Persona 不导入 Claude/Gemini 原生客户端的 OAuth 文件或 keychain 令牌；用户可继续用官方客户端登录，或把自己拥有且允许第三方使用的 API Key 存入 Persona。参考：[Claude Code 身份验证与合规](https://code.claude.com/docs/en/legal-and-compliance)、[Gemini CLI FAQ](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/faq.md)。

首次授权会打开系统浏览器，使用 `dynamic_agent_client` 注册后把发行的 client ID、访问令牌、轮换刷新令牌、scope 和过期时间加密保存在 Persona 凭据中。Persona 不输出令牌，不把它写入 Profile；刷新令牌轮换在本机文件锁下串行执行。重新授权需指定已有凭据，且新验证的 OIDC subject 必须匹配原记录。未授予 `chatgpt.tokens.use.direct` 或 `offline_access` 时不会保存凭据。CLI 不提供套餐额度查询，也不会在订阅授权失效时回退到 API Key 计费。

```powershell
persona ai auth chatgpt login --identity work
```

将创建时打印的凭据 UUID 与身份 UUID 写入 Profile：

```toml
[profiles.codex_plan]
provider = "openai-chatgpt-plan"
credential = "<identity-uuid>/<credential-uuid>/api_key"
api_key_env = "ACCESS_TOKEN"
model = "gpt-5-codex" # 可选，由 Codex app-server 解释
plan = "Plus"         # 仅供用户备注
```

运行时只接受 Codex app-server 的 stdio 方式，并固定使用官方 Responses provider：

```powershell
persona ai run --profile codex_plan -- codex app-server --listen stdio://
persona ai auth chatgpt login --identity work --credential <credential-uuid>
```

这接入的是供 IDE/客户端通过 JSON-RPC stdio 消费的 app-server，不是 Codex TUI。`model/list` 只用于展示客户端目录，不代表套餐权益；是否可用由实际请求结果决定。客户端仍应由用户安装并信任。官方规范：[Sign in with ChatGPT：开源应用](https://developers.openai.com/siwc/token-sharing-open-source/)、[Codex app-server 配置](https://developers.openai.com/siwc/token-sharing-open-source/codex-app-server)。

OpenAI 开源客户端接入规范：[Sign in with ChatGPT：开源应用](https://developers.openai.com/siwc/token-sharing-open-source/)。该流程需要独立授权与 scope 检查，不能把套餐名称或普通登录状态当作使用授权。

## 浏览器填写顺序

Bridge 先检查用户手势、条目授权、活动身份、条目类型和站点来源，全部通过后才解密字段并返回填写数据。这样错误来源或身份请求不会触发凭据解密。

页面加载、输入框焦点和它们触发的后续动作都保持“非用户手势”；扩展只把浏览器标记为可信的点击/键盘事件，以及浏览器快捷键或弹出页的明确操作作为用户手势。网页脚本合成的点击和键盘事件不能借 inline menu、搜索框回车或登录后的 TOTP 连填取得手势标记。TOTP 自动请求不会在找不到输入框时复制到剪贴板。Bridge 默认要求显式用户操作；若用户在扩展中启用自动填充，应同时确认本机 Bridge 策略允许该模式。
