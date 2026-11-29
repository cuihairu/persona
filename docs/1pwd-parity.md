# 1Password 对照矩阵（PERSONA-1PWD-003）

> 状态：滚动更新。基线 `d0f8de8`（2026-11-29 05:30 盘点）→ 持续补齐中。任务书：PERSONA-1PWD-003 三条完成标准（对照实现 / 双重对抗审查 / imac 实装并排截图）。

## 方法与红线

- **只学结构与交互，禁字节级拷贝**：1Password 插件本体（imac 已装版本）仅作行为参照；本仓不收 1Password 的任何代码、图标、文案字节。参考材料 `1pwd-ref/` 不进 git。
- 证据口径：每行带 commit hash / 测试名 / 截图文件名（`~/.cache/persona-ui-shots/`）。扩展行门禁 = typecheck + jest 全绿 + 涉及面截图；native 行与扩展行同票（fmt/clippy/cargo test）。
- 状态列取值：**对齐**（行为与 1P 同位）/ **偏差**（功能在但行为或覆盖面不同，附差异点）/ **缺失**（1P 有、persona 无，附队列行）/ **已修**（本轮对照后补齐，附 hash）/ **persona 独有**（1P 无对应，保留不丢）/ **不做**（明确出范围，附理由）。

## imac 实装实况（T4 前置，2026-11-29 探测）

- imac（Windows OpenSSH + WSL2）：**无 Chrome**（Program Files 与 %LOCALAPPDATA%\Google\Chrome 均不存在）；Edge 在装（20 个扩展，**无 1Password**，`aeblfdkhhhdcdjpifhhbdiojplfjncoa` 缺席）；无 1Password 桌面端；任务书所述 `1pwd-ref/` 目录不存在。
- 结论：T4 的「与 1Password 并排截图」需要先有 1Password 运行环境——装 Chrome + 1Password 扩展并登录其账户属用户侧动作（商业账户金库，agent 不可代登录）。**T1/T2/T5 照常推进**；T4 阻塞点如实记录，等待用户补环境或改指（Edge 可代 Chrome 加载 unpacked 扩展做 persona 侧半边截图）。

## 一、弹窗框架（popup shell）

| #   | 1Password 行为                                | persona 现状                                                             | 状态 | 证据                                                 |
| --- | --------------------------------------------- | ------------------------------------------------------------------------ | ---- | ---------------------------------------------------- |
| 1.1 | 双栏弹窗（左列表/右详情）                     | 双栏 panes + detail 面 + operator console                                | 对齐 | `popup-phase2-light.png`；popup.html                 |
| 1.2 | 顶部搜索框，`/` 聚焦                          | 同位，`/` 聚焦 + ↑↓/Enter/Esc 键盘导航                                   | 对齐 | popupNav.test.ts；popup-shortcuts-diag.png           |
| 1.3 | 全局快捷键开弹窗（1P Win/Linux Ctrl+Shift+X） | `_execute_action` 绑 Ctrl+Shift+X + open_search Ctrl+Shift+Y             | 对齐 | EXT-1P-018 `9fa3bbb`；manifest.test.ts               |
| 1.4 | 明暗主题跟随系统                              | data-theme 跟随 + 手动切换持久化                                         | 对齐 | popup-phase2-dark.png                                |
| 1.5 | 密度档（compact/normal）                      | 密度档 CSS（479px 媒体块 + knob 变量）                                   | 对齐 | popup-density-{compact,normal}.png；nightly zip 复验 |
| 1.6 | 界面语言                                      | en/zh_CN 双目录 + popupI18n 契约测试（HTML 占位符从不替换坑已修）        | 对齐 | EXT-1P-031 `96685f4`；popupI18n.test.ts              |
| 1.7 | hidden 属性被 display 规则压掉类渲染 bug      | 全局 `[hidden]{display:none!important}` 兜底 + computed display 探针断言 | 已修 | EXT-1P-033 `d2dc26c`                                 |

## 二、本站建议与自动填充（For this site / autofill）

| #   | 1Password 行为                           | persona 现状                                                                                                                                                | 状态 | 证据                                                                                                                                    |
| --- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | --------------------------------------------------------------------------------------------------------------------------------------- |
| 2.1 | 字段聚焦弹登录菜单                       | inline menu（focus 菜单，无痕标注，静默填充策略门）                                                                                                         | 对齐 | inlinemenu-\*.png；inlineMenu.test.ts                                                                                                   |
| 2.2 | 页面加载自动填登录                       | autoFillLoginOnLoad / onFocus / requireTrustedDomain 设置面                                                                                                 | 对齐 | settings.test.ts；Autofill settings 区                                                                                                  |
| 2.3 | 登录后链式填 2FA                         | autoFillTotpAfterLogin 链填                                                                                                                                 | 对齐 | settings.test.ts                                                                                                                        |
| 2.4 | 提交表单弹保存条（save/update/never）    | save bar 三键 + 编辑态 + 无痕抑制 + 页侧「·无痕」标注                                                                                                       | 对齐 | savebar-\*.png；EXT-1P-019 `db3e3cb`                                                                                                    |
| 2.5 | 右键菜单填充                             | contextMenus 权限 + contextMenu.js 随包                                                                                                                     | 对齐 | nightly zip 复验（EXT-1P-000）                                                                                                          |
| 2.6 | 生成密码直接填入聚焦框（generator→fill） | genFill（聚焦密码框填充）                                                                                                                                   | 对齐 | popup-genfill-demo.png                                                                                                                  |
| 2.7 | 建议行排序/弱命中淡显                    | match_strength 排序已有 + 弱命中淡显（<90 淡显仍可点）+ URL 搜索收口（SuggestionItem.url 桥出，副行显示域）；notes 搜索未桥（SnapshotMeta 无 notes，留观）  | 对齐 | EXT-1P-024 `02e5dea` + 026 `906a207`；isWeakMatch；popup-weakmatch-demo.png；popup-urlline-demo.png                                     |
| 2.8 | 两步式登录填充                           | loginSteps 引擎已有；实站回归清单未建                                                                                                                       | 偏差 | EXT-1P-050（纯文档走查行）                                                                                                              |
| 2.9 | Open & Fill（详情 URL 行点击开站并填充） | 详情 Website 行 Open & fill：新开 active 标签 → load 等待（15s 超时）→ 右键菜单同款填充中继（popupOpenFill，复用 request_fill/formScanner/loginSteps 引擎） | 已修 | EXT-1P-032 `34de244`；popupOpenFill.test.ts；CDP 双页真 e2e（OPENFILL_E2E_OK）；popup-openfill-detail.png + content-openfill-filled.png |

## 三、Vault 列表与过滤

| #   | 1Password 行为                             | persona 现状                                                                                                                                                                                                                                      | 状态 | 证据                                                                                                                                                                                                                                                                |
| --- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 3.1 | 分类过滤（All Items/Logins/Credit Cards…） | kindbar 十档 1P 形制（All/Favorites/Logins/2FA/Credit cards/Secure notes/Identities/SSH keys/API keys/Other）+ normalizeKind 精确映射 sync 线 PascalCase 名（修 TwoFactor 误入 Logins 旧账）；Trash 归 037、passkey 桶留 049（与 vault 条目异源） | 对齐 | EXT-1P-036 `ae993f1`；popupFilter.test.ts；popup-kindbar-demo.png                                                                                                                                                                                                   |
| 3.2 | Favorites ★ 标记与过滤                     | Favorites 档过滤 + **set_favorite（协议 v9 写路径，explicit 目标值幂等 + gesture 门 + identity 门）**；vault 行 ★/☆ toggle + 详情头 ★ toggle 真数据通路                                                                                           | 已修 | EXT-1P-025 `8f11198`；item_detail.rs set_favorite 用例；popup-favstar-demo.png                                                                                                                                                                                      |
| 3.3 | Tags 标签与导航位                          | core `Credential.tags`/`SyncItemSnapshot.tags` 早已在位（零迁移）——TS 解码捕获 tags（线格式不变）+ tagBar「#tag (n)」chip 条（无 tag 隐藏，toggle AND 进过滤，跨语言 fixture 钉 tags 向量）；tag 写路径与详情面显示随 5.3 编辑面拆票              | 已修 | EXT-1P-027 `adfcf3a`；popupFilter.test.ts（collectTags/matchesTag/AND）；sync_item_fixture_round_trips_with_rust（tags 双向钉）；CDP 真密文解码走查；popup-tags-bar/filtered.png                                                                                    |
| 3.4 | 多维组合过滤                               | 单维切换                                                                                                                                                                                                                                          | 缺失 | EXT-1P-038                                                                                                                                                                                                                                                          |
| 3.5 | Trash（已删列表+恢复）                     | 无 Trash 档（desktop/core 有 restore 能力，桥未出）                                                                                                                                                                                               | 缺失 | EXT-1P-037                                                                                                                                                                                                                                                          |
| 3.6 | 大 vault 虚拟滚动                          | appendBatches 分批 append（60 行/批、批间 rAF yield、可停、序保真，popupLazyList.ts）替代全量单 pass；首屏一批即现，每帧 DOM 上限 jest 钉死（≤60 行×9 元素/帧）                                                                                   | 已修 | EXT-1P-039 `481c546`；popupLazyList.perf.test.ts（500 项 fixture 节点上限断言）；真实 Chromium 实测 sync 4.8ms/0 longtask vs batched 141ms 总/首 append 0.1ms/0 longtask（本机 sync 本就一帧内，分批价值=每帧工作量有界+慢机渐进首屏）；popup-largelist-batched.png |
| 3.7 | 大 vault 列表行信息（标题+用户名+域）      | 行含 title+username+域（tail hostFromMeta 早已有；建议面域由 026 补齐）                                                                                                                                                                           | 对齐 | EXT-1P-026 `906a207`；renderCloudItems tail                                                                                                                                                                                                                         |

## 四、条目详情面

| #   | 1Password 行为                                     | persona 现状                                                                                                                                                                                        | 状态           | 证据                                                                                                                    |
| --- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ----------------------------------------------------------------------------------------------------------------------- |
| 4.1 | 登录项详情（用户名/密码掩码/2FA 实码倒计时）       | 三行 + copy 自动清剪贴板倒计时 + totp 实码                                                                                                                                                          | 对齐           | popupDetail.test.ts（ticker/clear 全覆盖）                                                                              |
| 4.2 | 银行卡详情（卡号/持卡人/有效期；CVV 不显示仅复制） | **get_item_detail（协议 v9）+ 卡片脸六行**                                                                                                                                                          | 已修           | EXT-1P-023 `889fc05`；item_detail.rs；popup-carddetail-demo.png                                                         |
| 4.3 | 详情底部 Added/Updated/Last used 元数据            | get_item_detail 三戳（RFC3339，never-read 省略）+ `.detail-meta` footer                                                                                                                             | 已修           | EXT-1P-031 `80d1ae7`；item_detail.rs；popup-detailmeta-demo.png                                                         |
| 4.4 | 自定义字段（Custom Fields 区+逐字段复制）          | get_item_detail fields[]（text/date 带值，concealed 无值 copy-only）+ Custom Fields 区分节渲染                                                                                                      | 已修           | EXT-1P-033 `3bdf49b`；item_detail.rs；popup-customfields-demo.png                                                       |
| 4.5 | Secure Note 只读详情                               | **get_item_detail secure_note 块（per-item-key 加密正文，空白省块）+ 详情 Note 行 pre-wrap 只读**（无 copy 角色，kind 即翻脸，缺载荷降级 —）；富文本分节不做（core 注释明示 MVP 纯文本）            | 已修           | EXT-1P-028 note 步 `758f25e`；secure_note_detail.rs；popupDetail.test.ts；popup-securenote-detail.png                   |
| 4.6 | Identity 详情+填表                                 | **get_item_detail identity 块（13 字段，空白可选全省略）+ 详情 identity 脸 12 行全 display-only**（ID 证件照渲染=面板是会话门控的刻意读取；native copy 白名单不带证件字段，无 copy 按钮）；填表未出 | 已修（详情半） | EXT-1P-028 identity 步 `09e89ab`；identity_detail.rs；popupDetail.test.ts；popup-identity-detail.png；填表归 EXT-1P-047 |
| 4.7 | Documents/Attachments 面                           | core/desktop 已有，桥未出                                                                                                                                                                           | 缺失           | EXT-1P-048                                                                                                              |
| 4.8 | SSH key 条目面                                     | persona-ssh-agent 独立存在，未以条目进桥                                                                                                                                                            | 缺失           | EXT-1P-049（探路行）                                                                                                    |
| 4.9 | API Credentials 详情（key/secret/token/权限/过期） | **get_item_detail api_key 块 + 详情脸五行**：key 明文渲染，secret/token 掩码 ••• copy-only（机密不进 DOM），permissions/expiry 仅显示；copy 白名单加 api_key/api_secret/token 三臂（空白可选拒绝 not_found，非 key 项 unsupported） | 已修           | EXT-1P-028 api-key 步 `20f20ce`；api_key_detail.rs（面+copy 两测）；popupDetail.test.ts；popup-apikey-detail.png        |

## 五、条目创建与编辑

| #   | 1Password 行为                                                | persona 现状                                                                                | 状态 | 证据                                                                        |
| --- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ---- | --------------------------------------------------------------------------- |
| 5.1 | 顶部 + New Item → 登录项表单（name/username/password/域预填） | **newItemBtn + 新建登录项面**（save_credential 零新协议复用，origin 预填/无 origin 禁提交） | 已修 | EXT-1P-034 `9bb3ca9`；popup-newitem-\*.png；popupNewItem.test.ts            |
| 5.2 | 表单内调生成器填密码                                          | niGenerate（generatePassword length 20）                                                    | 已修 | 同上                                                                        |
| 5.3 | 编辑已有条目全部字段                                          | 桥无 update-item 全字段命令（save_credential 仅更新密码）                                   | 缺失 | 未拆行——依赖 031/033 载荷落地后拆（编辑面=1P 编辑表单对照，代价大，先记账） |
| 5.4 | 新建其他类型条目（card/note/identity…）                       | 仅登录项（028 kind 读面已全落：identity/note/api_key 详情+copy 见 4.5/4.6/4.9；新建表单是独立面） | 缺失 | 未拆行——028 读面完成（`20f20ce` 等），创建表单代价大先记账                 |

## 六、生成器（Generator）

| #   | 1Password 行为                              | persona 现状                                                                                                                     | 状态 | 证据                                                                                                    |
| --- | ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ---- | ------------------------------------------------------------------------------------------------------- |
| 6.1 | Characters/Passphrase 双模式分段控件        | seg 分段 + 词数 3-10 与 native 校验对齐                                                                                          | 对齐 | EXT-1P-017 `d089f4b`；genMode.test.ts；popup-generator-modes.png（040 核对：实点切换词数组/字符组互换） |
| 6.2 | 强度条                                      | zxcvbn 分数条（genStrength）                                                                                                     | 对齐 | popup-strength-demo.png                                                                                 |
| 6.3 | 生成历史（跨会话保留）                      | genHistoryStore 持久化 chrome.storage.local（上限 20 条，storage 故障降级会话级）+ 生成卡内 Clear history 钮                     | 已修 | EXT-1P-041 `60232fa`；genHistoryStore.test.ts；popup-genhistory-demo.png                                |
| 6.4 | 复制并关闭/填充到聚焦框                     | copy/fill 成功后 600ms 反馈即关窗（1P copy&close 同位，失败不关）；genFill 无密码目标时禁用+提示 title（probe 三段链，布尔过境） | 对齐 | EXT-1P-042 `2cf45a2`；popup-genfill-{disabled,enabled}-demo.png                                         |
| 6.5 | 生成器独立页/侧栏位（1P 左栏 Generator 项） | 常驻生成卡即弹窗形态同位（036 审计结论：单页卡片流不做伪侧栏导航；独立页形态随桌面版 parity 评估）                               | 对齐 | EXT-1P-036 台账 2026-11-29                                                                              |

## 七、Watchtower

| #   | 1Password 行为               | persona 现状                                                                                                                                                                                                                                                                                                                                                                         | 状态 | 证据                                                                                                                                                                                                                                                                                      |
| --- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 7.1 | 弱密码/复用/无 2FA/陈旧 四桶 | 四桶 health_scan 渲染                                                                                                                                                                                                                                                                                                                                                                | 对齐 | popup-watchtower-demo.png；popupWatchtower.test.ts                                                                                                                                                                                                                                        |
| 7.2 | 泄露检查（HIBP k-匿名）      | `check_breaches` 显式动作（协议 v9 追加，会话门禁，health_scan 保持不联网恒 skipped）：k-匿名 5 位 SHA-1 前缀出网、明文/全摘要不出机，回复仍纯元数据；checker 构造失败如实降级 `unavailable` 并注记（不冒充「无泄露」）；popup「Check for breaches」按钮→breached 桶 chip（仅 checked 态出现，offline 报告不冒充泄露结论）+下钻行带 breach_count；域泄露告警（站点级数据集）另行延期 | 已修 | EXT-1P-029 `951303d`；bridge::tests::breach（stub checker 断言 checked/breach_count/unavailable 降级/会话门/locked 拒）；popupWatchtower.test.ts（14 测试）；CDP 真点击链路（offline 报告→按钮→checked 报告→Breached 桶下钻）；popup-watchtower-offline.png + popup-watchtower-breach.png |
| 7.3 | 桶点击下钻到条目列表         | 桶点击过滤到该桶（再点复原，aria-pressed；空桶显示零注记）；行点击开详情已有                                                                                                                                                                                                                                                                                                         | 对齐 | EXT-1P-043 `aaad6db`；popupWatchtower.test.ts；popup-watchtower-drilldown-demo.png                                                                                                                                                                                                        |
| 7.4 | http 不安全站点桶            | core InsecureUrl 规则（http:// 中、无 scheme 不冤枉，Medium）→ bridge 第 6 桶 insecure + 桶位渲染；旧 daemon 缺字段降级                                                                                                                                                                                                                                                              | 已修 | EXT-1P-043 `aaad6db`；scan_health_flags_insecure_http_urls；popup-watchtower-insecure-demo.png                                                                                                                                                                                            |

## 八、设置与锁定

| #   | 1Password 行为                     | persona 现状                                                                                                                                                          | 状态                 | 证据                                                                                  |
| --- | ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | ------------------------------------------------------------------------------------- |
| 8.1 | 自动锁定超时档位                   | 桥 get_autolock（无会话门）/set_autolock（会话门，拒覆盖损坏配置）+ popup Auto-lock 下拉（60/300/900/3600/0=从不；1P「立即」档在 CLI 0=从不语义下不可表达）           | 已修                 | EXT-1P-044 `4e9477f`；autolock_protocol_cases；popup-autolock-default/saved.png       |
| 8.2 | 顶栏常驻锁定按钮                   | `lock_now` 桥命令（v9 追加；session 门+幂等，lock=清 `PERSONA_MASTER_PASSWORD` 派生源）+ topbar 锁钮 + 锁后 chip 经真实 ping 重绘「Locked」+ vault 面常规路径如实降级 | 已修                 | EXT-1P-030 `2a271de`；bridge::tests::lock；popup-lock-now.png                         |
| 8.3 | 填充快捷键（1P Ctrl+Shift+L 习惯） | fill_suggested 命令（Ctrl+Shift+L / mac ⌘⇧L）→ content 冷建议补取→最强 password 候选→request_fill 同路                                                                | 已修                 | EXT-1P-045 `b97416f`；manifest.test + autofillUx.test；content-fillsuggested-demo.png |
| 8.4 | 快捷键面板                         | chrome.commands.getAll 实注册渲染（含改绑/未绑定行 + i18n）                                                                                                           | 对齐                 | EXT-1P-046 `cac591a`；popup-shortcuts-panel.png（含 045 Ctrl+Shift+L）                |
| 8.5 | 域策略（trusted/blocked）          | 手动信任/拉黑 + 填充策略门                                                                                                                                            | 对齐                 | Domain security 区；domainPolicy.test.ts                                              |
| 8.6 | 无痕窗口策略                       | 无痕抑制保存/密写，保留填充                                                                                                                                           | persona 独有实现路径 | EXT-1P-019 `db3e3cb`（1P 亦有无痕处理，行为同位）                                     |

## 九、persona 独有（1P 无对应，T3 红线：不得丢）

| #   | 能力                                                                     | 现状                                                 | 证据                                                      |
| --- | ------------------------------------------------------------------------ | ---------------------------------------------------- | --------------------------------------------------------- |
| 9.1 | **设备同步**：SRP 设备注册/登录/设备清单 + 登录感知 herald（新设备告警） | 三端共享 C ABI（Android E2E 已验）；popup Account 区 | MOBILE_HARMONY_BRIDGE.md；account.rs；E2E 台账 2026-11-29 |
| 9.2 | **加入同步组**（Connect server push/pull/冲突裁决 adopt）                | popup cloudConnect + Pull/Push + conflict 行         | cloudSync.test.ts；conflict UI 行                         |
| 9.3 | **NMH 本地桥架构**（native messaging → persona bridge daemon，26 方法）  | 全部扩展能力底座                                     | DESIGN-1PASSWORD.md                                       |
| 9.4 | passkey provider（create/assert + 桌面审批门）                           | 协议 v2 passkey 面                                   | passkey\*.rs；contextMenu                                 |
| 9.5 | 域上下文建议（Stage 4 context hint 行）                                  | context.toml host/project 正则                       | suggestions.rs                                            |

## 十、明确不做（出范围）

SSO 解锁 / devtools 面板 / 悬浮 tooltip / 密码显隐眼钮（copy-only 哲学替代）/ Share 面（多用户共享）/ 多账户切换 / 1Password 应用全页面（仅弹窗对标）/ 生成器历史服务端同步 —— 除非用户改指。

## 双重对抗审查（T5）

- [ ] parity 对照审查（逐行核对本表证据链）
- [ ] codex 安全审查（重点：CVV/密码/TOTP 秘密不落弹窗 DOM；copy 自动清；无痕抑制；NMH 会话门）
- 审查记录落盘处：本节追加（审查人/日期/结论/修复 hash）。

## imac 实装与并排截图（T4）

- [ ] 加载 unpacked（弹窗）——截图 1：弹窗总览
- [ ] 生成器——截图 2
- [ ] 填充（save bar / inline menu）——截图 3
- [ ] 设置——截图 4
- [ ] 同步组（persona 独有面）——截图 5
- 阻塞记录：imac 无 Chrome、Edge 无 1Password（见上文「imac 实装实况」）；1Password 侧并排截图待用户补环境。persona 侧截图可先行（Edge 加载 unpacked）。
