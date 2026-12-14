# AI 客户端凭据

Persona 的保险库继续管理 API Key，客户端启动时按用户指定的身份和凭据引用取值。明文只注入本次子进程环境，不写入 shell 历史或配置文件。凭据解密沿用 Core 的审计与交互验证。

```powershell
persona ai run --env OPENAI_API_KEY=work/OpenAI/api_key -- codex
persona ai run --env ANTHROPIC_API_KEY=personal/Claude/api_key -- claude
```

可以重复 `--env NAME=IDENTITY/ITEM/FIELD` 传入多个变量。凭据名称必须在身份内唯一。名称冲突、缺少字段、身份不可用或 Vault 锁定时，命令失败并且不启动客户端。

此命令支持用户管理的 API Key 和兼容环境变量的客户端。网页会员、Claude Code/Codex 的官方 OAuth 订阅不能据此转换成 API 权益。套餐额度、订阅状态查询、官方 OAuth 登录和自动切换账号目前不在实现范围内。不要把 API Key 写进仓库文件或将该命令用于不受信任的可执行文件。

## 浏览器填写顺序

Bridge 先检查用户手势、条目授权、活动身份、条目类型和站点来源，全部通过后才解密字段并返回填写数据。这样错误来源或身份请求不会触发凭据解密。

自动填充由页面加载或输入框焦点触发时会标记为非用户手势。TOTP 自动请求不会在找不到输入框时复制到剪贴板。Bridge 默认要求显式用户操作；若用户在扩展中启用自动填充，应同时确认本机 Bridge 策略允许该模式。
