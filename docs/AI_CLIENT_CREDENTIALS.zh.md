# AI 客户端凭据

> 产品边界：Persona 的核心是密码、密钥和数字身份的安全管理。客户端启动注入、SSH 配置生成和浏览器自动填写都只是这些身份凭据的受控使用入口；它们不应演变成独立的通用自动化平台，也不应绕开保险库、身份选择、授权和审计语义。

Persona 的保险库继续管理 API Key，客户端启动时按用户指定的身份和凭据引用取值。身份与凭据引用是配置的事实来源；Profile 只记录怎样把选定凭据交给客户端。明文只注入本次子进程环境，不写入 shell 历史或配置文件。凭据解密沿用 Core 的审计与交互验证。

```powershell
persona ai run --env OPENAI_API_KEY=work/OpenAI/api_key -- codex
persona ai run --env ANTHROPIC_API_KEY=personal/Claude/api_key -- claude
```

可以重复 `--env NAME=IDENTITY/ITEM/FIELD` 传入多个变量。身份和条目段都接受名称或 UUID；自动化 Profile 建议使用身份 UUID 与凭据 UUID，避免重命名后失效。名称引用要求身份名可匹配、凭据名在身份内唯一。引用无效、缺少字段、身份不可用或 Vault 锁定时，命令失败并且不启动客户端。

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

用 `persona ai profiles` 查看配置，用 `persona ai run --profile work -- codex` 运行客户端。API Key 变量必须以 `_API_KEY` 或 `_API_TOKEN` 结尾。Profile 会清除子进程继承来的常见模型服务密钥变量，再注入指定身份的密钥，减少 shell 中其他账号凭据串用。

此命令支持用户管理的 API Key 和兼容环境变量的客户端。套餐和续订日期是用户维护的备注，Persona 不会声称已从服务商核验。OpenAI 已为符合条件的开源客户端提供官方 Sign in with ChatGPT 流程，可在用户明确授权后使用其 ChatGPT 套餐处理符合条件的请求；这和 API Key 计费是两种不同授权。本 CLI 尚未实现该 OAuth 流程或额度状态读取，目前配置只管理 API Key。其他厂商的网页登录套餐也不能据此转换成 API 权益。不要把 API Key 写进仓库文件或将该命令用于不受信任的可执行文件。

OpenAI 开源客户端接入规范：[Sign in with ChatGPT：开源应用](https://developers.openai.com/siwc/token-sharing-open-source/)。该流程需要独立授权与 scope 检查，不能把套餐名称或普通登录状态当作使用授权。

## 浏览器填写顺序

Bridge 先检查用户手势、条目授权、活动身份、条目类型和站点来源，全部通过后才解密字段并返回填写数据。这样错误来源或身份请求不会触发凭据解密。

页面加载、输入框焦点和它们触发的后续动作都保持“非用户手势”；扩展只把浏览器标记为可信的点击/键盘事件，以及浏览器快捷键或弹出页的明确操作作为用户手势。网页脚本合成的点击和键盘事件不能借 inline menu、搜索框回车或登录后的 TOTP 连填取得手势标记。TOTP 自动请求不会在找不到输入框时复制到剪贴板。Bridge 默认要求显式用户操作；若用户在扩展中启用自动填充，应同时确认本机 Bridge 策略允许该模式。
