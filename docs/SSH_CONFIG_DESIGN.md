# Persona SSH Config Provider (L2) — 设计

> 产品边界：Persona 的核心仍是密码、密钥和数字身份管理。此 Provider 仅生成 OpenSSH 客户端配置；SSH 私钥与 passphrase 仍由 Persona 的密钥库/SSH Agent 负责，host、跳板机和模板配置不承载身份秘密。配置生成不得复制私钥，也不取代身份授权和审计。

> 状态:已实现(数据模型 + 解析引擎 + 渲染器 + CLI)。实现细节见 crate `ssh-config/`。
> 设计说明用于评审本分支中的 SSH 配置管理功能。

## 目标

消除多机器间 `~/.ssh/config` 的分叉与手合并:**仓库存模板 + 本机 facts,每台机自己 render**。

L2 只做"生成式"接管:模板 + facts → 渲染成 ssh config 的 `Include` 片段。不接管连接路径(L3)、不发证书(L4)、不碰 vault(key 仍走 L1 agent)。这项自动化负责把已管理身份密钥的引用接到 OpenSSH；密钥本体继续留在 Persona 的安全边界内。

## 架构

新增独立 crate `persona-ssh-config`(`ssh-config/`),**不依赖 persona-core**——host 连接信息非敏感,纯数据解析 + 合并 + 渲染。镜像 `agents/ssh-agent/src/policy.rs` 的 TOML 范式(serde + `#[serde(default)]` + env/默认路径发现)。

```
ssh-config/
  src/lib.rs      公共 API: load()/load_from(), render_config(), write_snippet(), ensure_include()
  src/model.rs    serde 结构: SshConfigSource / MachineSource / HostDef
  src/merge.rs    解析引擎: 继承 + 变量替换 + 覆盖 + gateway→ProxyJump → ResolvedConfig
  src/render.rs   ResolvedConfig → ssh config 文本(托管标记头 + Host 块)
  tests/          resolve/render 行为 + 幂等 + IO
```

CLI:`persona ssh config render|enable|list|search|init`,嵌在 `commands::ssh`(新增 `Config` 变体)。该命令**不要求 workspace/vault**(读自己的源文件),`main.rs::command_requires_workspace` 已对其放行。

## 数据模型(两个 TOML 文件)

| 文件                          | 内容                                                                           | 提交策略             |
| ----------------------------- | ------------------------------------------------------------------------------ | -------------------- |
| `~/.persona/ssh-config.toml`  | `[defaults]`(Host \*)+ `[vars]` + `[[templates]]` + `[[hosts]]`                | 共享,提交            |
| `~/.persona/ssh-machine.toml` | `[machine]` facts + `[vars]` 覆盖 + `[hostvars.<host>]` + `[overrides.<host>]` | 本机,单独提交/不提交 |

- `defaults` = `Host *` 的全局字段。
- `templates` = 可被 `inherits`,不可直连;支持多继承(`inherits = ["a","b"]`,后者覆盖前者)。
- `hosts` = 渲染输出,按声明顺序;带 `aliases`(共享同一解析块)、`inherits`、`gateways`、`resolve_command`(L3,记录不执行)。
- 字段 = 开放式:`#[serde(flatten)]` 把任意 OpenSSH 关键字收进 `BTreeMap<String, toml::Value>`,归一化时按 TOML 类型决定标量/列表(字符串→标量;数组→列表如 `IdentityFile`)。**无需枚举所有关键字**。bool→`yes`/`no`、int→字符串(如 `Port = 22`→`"22"`)。
- 路径发现(同 agent-policy):env `PERSONA_SSH_CONFIG_FILE` / `PERSONA_SSH_MACHINE_FILE`,否则 `~/.persona/` 下默认名;machine 文件缺失则按空 facts。

## 合并语义(精确)

每个 host 解析成**单个** `ResolvedHost` → 渲染成**单个** `Host` 块,**绝不拼接多块**,因此 OpenSSH 的 first-value-wins 自然满足。解析顺序(后者覆盖前者):

1. `defaults`(全局)作底;
2. `inherits` 链上的 templates(按列表顺序;**路径式环检测**,菱形继承合法);
3. host 自身字段;
4. `gateways` → `ProxyJump`(见下);
5. machine 的 `[overrides.<host>]`(最高优先级);
6. 变量替换 `{{ vars.x }}` / `{{ hostvars.<host>.<field> }}` / `{{ machine.x }}`(`hostvars.self.<field>` 指当前 host)。未定义变量 → 报错。

- **`IdentityFile` 等列表项累加**(跨 globals/template/host),去重保序——符合 ssh 语义。
- **`gateways`**(L2 边界):空→无;首项 `direct`→直连不出 `ProxyJump`;首项具名 host→单跳 `ProxyJump = <host>`。`direct`+回退 / 多跳链属 **L3**,L2 仅取首项并发 warning。
- 渲染顺序:`Host *` 在前,其后 hosts 按声明顺序;字段按 `BTreeMap` 字母序(确定性→**幂等**,重渲染字节相等)。

## 渲染产物 & 落地

- 渲染文本包在 `# BEGIN/END persona` 标记间,写入 `~/.ssh/persona.conf`(整文件由 persona 拥有,覆写)。
- `enable` 另在 `~/.ssh/config` **顶部**确保 `Include persona.conf`(顶部 = 让 persona 的块先被看到,first-value-wins 友好;相对路径,跨机可移植)。
- 幂等:重渲染同字节;`Include` 行已存在则不重复加(按 `Include` + basename `persona.conf` 识别,兼容 `~/.ssh/persona.conf` 等写法)。

## CLI

| 命令                                                                      | 行为                                                                          |
| ------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `persona ssh config render [--write\|--check] [--source P] [--machine P]` | 无参=打印 stdout;`--write`=写片段;`--check`=与现有片段比较,变更则非零退出(CI) |
| `persona ssh config enable`                                               | 写片段 + 确保 `~/.ssh/config` 有 `Include`                                    |
| `persona ssh config list [--host <substr>]`                               | 列出解析后的 hosts(User@Host:Port + IdentityFile)                             |
| `persona ssh config search <kw>`                                          | 搜 host 名 / 字段值                                                           |
| `persona ssh config init [--out P]`                                       | 写 starter `ssh-config.toml`(已存在则拒绝覆盖)                                |

## 非目标(L2 之外)

- **L3 运行时 resolver**:`gateways` 的 `[direct, jump]` 运行时回退、多跳链、`ResolveCommand` 动态解析、`ProxyCommand` 接管连接。L2 静态生成无法做"回退"——遇此场景发 warning,取首项。
- **L4 CA / 短期证书**。
- 接管整个 `~/.ssh/config`(已选 Include 片段);config 源进 vault(已选平面文件)。
- 模板 `{% if %}` DSL——MVP 用变量替换 + `[overrides]` + machine facts 覆盖大多数条件场景。

## 验证

- `cargo test -p persona-ssh-config`:16 个测试覆盖继承优先级、first-wins(单块)、IdentityFile 累加去重、hostvars.self、machine 覆盖、gateway→ProxyJump、环检测、未定义变量报错、渲染幂等、`ensure_include` 幂等/建文件。
- 集成:用真实 host 建源,渲染后 `ssh -G <host>` 验证解析(HostName/Port/User/IdentityFile)正确。
- 透明性:纯标准 ssh config,`ssh/scp/rsync/git` 行为不变(无包装器)。
