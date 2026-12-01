# 扩展缺口收口设计

状态：设计已定稿待实现（2026-12-02）。覆盖 T4 桥重验暴露的三个缺口（见 `todo.md`
EXT-1P-053 进展注记与 `~/.fleetd/shots/t4/` 证据）：

| 部分 | 缺口                                                                                       | 工单       |
| ---- | ------------------------------------------------------------------------------------------ | ---------- |
| 1    | popup 条目列表只活在 Connect server 后面——没有它 `get_item_detail` 够不着                  | EXT-1P-055 |
| 2    | `save_credential` 的 origin 门拒绝/误解析非 http(s) origin；保存条能出现在注定存不了的地方 | EXT-1P-056 |
| 3    | NMH `allowed_origins` 只钉一个扩展 ID；CRX 安装拿到另一个 ID，桥直接拒                     | EXT-1P-054 |

三件事一个主题：**扩展必须能独立端到端工作——没有 Connect server、不需要特殊部署知识。**

---

## 部分 1 — popup 本地库列表（桥 `list_items`，协议 v11）— EXT-1P-055

### 根因

popup 的条目列表完全构建在云同步数据面上（`popup.ts` `pullAndRender` → `pullCloudOps` →
`buildItemViews` → `decryptItemViews`），它需要 `sync_connect` 发出 `server_url` + token +
组密钥——也就是一台在跑的 Connect server。桥协议（v10，34 能力）**没有 vault 列表命令**：
`get_suggestions` 按 origin 圈定、`find_for_save` 只服务保存面、`list_attachments` 按条目。
结果：无服务器机器（恰是 T4 的 imac 环境）列表区无从渲染，`get_item_detail`——它自 v9
就存在且好使——从 popup 够不着。T4 日志如实记为「get_item_detail 挂云同步列表」。

### 备选方案

- **A. 新桥命令 `list_items`**（选定）。桥本来就在为 `get_suggestions` / `get_item_detail` /
  `update_item` 读本地库；只读元数据列表与它们同一信任级。一条新命令，协议 v11。
- **B. 用通配 origin 复用 `get_suggestions`**——否：其语义是 origin 匹配（TLD+1 绑定打分），
  「列出一切」是对语义的滥用，且匹配逻辑演进时会持续错下去。
- **C. 从本地密文缓存渲染**（`chrome.storage.local` 云缓存）——否：只有成功同步过一次才存在；
  服务器优先缺席的机器永远不会有。

### 设计

**桥侧（`cli/src/commands/bridge/`）**

- 新命令 `list_items`，协议 **v11**（hello `protocol_version` 10 → 11，`capabilities` 增
  `list_items`，版本表增 v11 行）。
- 请求载荷：`query?: string`（name + username 不区分大小写子串过滤；缺省=全部），不设
  `user_gesture`——会话认证的只读元数据，与 `get_suggestions` 同门类（HMAC 会话必须；
  锁定库返回 `locked:` 错误类）。
- 圈定：仅活动身份（与 `get_suggestions` 同规）；无活动身份时回退全量，镜像
  `find_credentials_for_save` 的现行为。
- 应答载荷（仅元数据——永不携带密码/TOTP/秘密材料）：

```json
{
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
```

- 尺寸：Chrome native messaging 对 host→Chrome 消息封顶 1 MB。元数据行约 200 B，不封顶的
  应答安全支撑约 4k 条。v11 带防御性封顶：host 在 500 条处停手并置 `truncated: true`
  （`total` 仍报全量）；`query` 就是大库导航的预期入口。分页明确推迟到真实库撞顶再做。
- 审计：`bridge_list_items` 事件，元数据级（无秘密暴露），与 `get_suggestions` 日志口径一致。

**扩展侧**

- `nativeBridge.ts`：`listItems(query?)` + `ListItem` 接口（协议注记 v11）。
- `popup.ts`：列表源改为条件式——`loadCloudConn()` 拿到连接时现有 pull/render 路径原样运行；
  拿不到时新的本地面（`renderLocalItems`）用 `list_items` 填充同一列表区。两个面都进现有
  `showDetail`（详情面本就骑 `get_item_detail`，对本地库好使，与列表源无关）。云状态行保持
  如实：本地面写 `Local vault • N items`（绝不冒充已同步数据）。
- 搜索框：现有 popup 搜索照旧客户端过滤；本地面下若客户端过滤对被截断列表扑空，则尽力
  补一发 `list_items(query)` 重查（边缘场景）。

**协议 v11 清单**（版本钉散布各处——之前吃过亏）：

1. `docs/BRIDGE_PROTOCOL.md` + `.zh.md`：hello 示例版本、capabilities 数组、§命令参考、
   版本兼容表。
2. Rust 侧钉：`cli/src/commands/bridge/` 全量 grep `protocol_version`（pairing + passkey
   有字面钉）——一起动。
3. 扩展 `nativeBridge.ts` hello `protocol_version: 10` → `11`。
4. `tests/` 全量扫字面版本钉（grep，别信记忆）。
5. 门禁：桥测试套件、扩展 typecheck + jest、`cargo clippy --workspace --all-targets
--all-features -- -D warnings`、fmt（根 + desktop/src-tauri 分开跑）。

### 验收

- 无服务器环境（imac `t4-vault`，已种子化，无 Connect server）：popup 显示本地列表，点条目
  经 `get_item_detail` 渲染详情面——恰是 T4 挂掉的那个面。
- 配置了服务器时云面行为与之前完全一致（无回归）。
- 锁定库：列表区显示解锁 CTA，无错误刷屏。
- 桥测试覆盖：happy path、`query` 过滤、身份圈定、截断标志、锁定拒绝、空库。

---

## 部分 2 — save_credential origin 策略与保存条门控 — EXT-1P-056

### 根因

两层，T4 都撞上了：

1. **宿主门**（`cli/src/commands/bridge/status.rs` `origin_to_host`）：`Url::parse(origin)` 后
   取 `host_str()`。按 scheme 的行为：

   | Origin                        | 结果                                                          |
   | ----------------------------- | ------------------------------------------------------------- |
   | `https://github.com`          | ok——真实路径                                                  |
   | `http://example.com`          | ok（host 能解析；明文传输告警是 Watchtower 的事，不归保存门） |
   | `about:blank`                 | 能解析，`host_str()` = None → 裸 `invalid_origin` 错误        |
   | `chrome-extension://<id>/...` | host = 扩展 ID——荒谬的归属                                    |
   | `chrome://settings`           | host = `settings`——**静默错误绑定**                           |

2. **内容脚本侧 offer**：保存条的 offer 在提案时没有 scheme 门，bar 能出现在存不了却只会报
   错的页面（about:blank iframe——恰是 T4 场景）。用户看到一个只能产出错误的保存按钮。

真实用户路径（https 页面登录表单 → 保存条 → `saveCredential`）已全链接通
（`saveDetect.ts` → `content/saveBar.ts` → background `takePendingSave` → 桥
`save_credential`）且有单测；缺的是无站点 origin 场景的策略，外加真实站点的端到端证明。

### 设计

- **offer 侧门（主修）**：`saveDetect.ts` 仅在帧的 `location.origin` 为 `http:`/`https:` 时
  产出 `SaveProposal`。非 http(s) 帧不出保存条——没东西可点，也就没东西可拒。与 1Password
  行为一致，整类 T4 式困惑现场消失。
- **宿主侧精确化**：`origin_to_host` 增加显式 scheme 白名单（仅 http/https）；其他 scheme
  返回新的独立错误 `unsupported_origin: <scheme>`，替代裸 `invalid_origin`，更替代静默误解析
  （`chrome://settings` 案例）。落在 `save_credential` + `find_for_save` 路径。fill/suggest
  路径维持既有门。
- **不做无归属保存**：无站点绑定的保存继续按设计拒绝——归属正是让 `find_for_save` /
  `request_fill` 可信的安全性质。想存无站点上下文凭据的用户走 popup 新建表单
  （`create_item`，协议 v10），它已存在。
- 审计行记录被拒 scheme（`bridge_save_credential` + `unsupported_origin`），T4 式困惑从此
  可从日志定位。

### 验收

- Jest：`about:blank`/`chrome-extension://` 帧不出保存条；https 帧出。
- 桥测试：各非 http(s) scheme 返回 `unsupported_origin`；`chrome://settings` 不再于任何路径
  产出 `settings` 绑定。
- E2E（T4 缺口的如实收口）：真实 https 登录页 → 提交 → 保存条出现 → 保存 → 条目在库
  （CLI 交叉复核）——imac 上做，与 T4 同环境。

---

## 部分 3 — NMH `allowed_origins` 多 ID — EXT-1P-054

### 根因

扩展身份取决于安装方式：由 `packaging/extension/persona-crx.pem` 签发的 CRX 钉在 ID
`ihbknafdcphgaliaejkicmhpacbnkiio`，而开发/CI 的 unpacked 加载派生路径哈希 ID（imac：
`nnemicmpigkgcijocffhifgeeofbaejn`）。两个安装脚本
（`scripts/native-messaging/install-native-host.sh` / `.ps1`）都只从单一用户提供的 ID 构建
`allowed_origins`。真用户拖装发布 CRX 拿到钉住的 ID，而 NMH manifest 只信他们恰好传过的那个
ID（部署文档按 unpacked 安装写成），Chrome 在任何配对 UI 起来之前就拒绝 native messaging
——失败形态是静默死桥。

### 备选方案

- **A. 多 ID `allowed_origins` + 恒含 CRX 钉 ID**（选定）。脚本接受逗号分隔 ID 列表并恒加
  CRX 钉 ID。一份 manifest 覆盖两种安装形态；零运行时成本；不破坏开发流。
- **B. 只许 CRX 安装（全境强推钉 ID）**——否：unpacked 加载是开发/验证工作流（T4/T5 靠它）；
  强推 CRX 会断它，也断 Windows 侧载路径。
- **C. 桥启动时动态派生 allowed_origins**——不可行：manifest 是 Chrome 在 host 起跑前消费的
  静态 JSON。

### 设计

- `install-native-host.sh`：`$1` 接受逗号/空格分隔多 ID；manifest 的 `allowed_origins` =
  用户 ID 与常量 `PERSONA_CRX_EXTENSION_ID=ihbknafdcphgaliaejkicmhpacbnkiio` 的并集，去重；
  每项安装前按 32 字符 `[a-p]` ID 形状校验。
- `install-native-host.ps1`：`-ExtensionId` 同语义（参数名不变——既有调用不受影响）。
- `docs/BRIDGE_PROTOCOL.md` + `.zh.md` NMH 节：示例展示两条目，一行说明两种 ID 来源
  （CRX 钉 vs unpacked 路径哈希）。
- 安全注记：放宽 `allowed_origins` 恰好增加两个信任锚——我们自己的 CRX 钉 ID（只有私钥 pem
  的持有者能发布该 ID）与操作者自报的 ID。无通配。

### 验收

- 脚本冒烟：两份脚本生成的 manifest 都是合法 JSON 且含两条 origins。
- imac 复跑：用 unpacked ID 安装 → manifest 同时列出 CRX ID；CRX 安装可配对。
- 双语文档更新。

---

## 顺序

1. **EXT-1P-054** 先落（小、对真实用户是部署阻塞、无协议面）。
2. **EXT-1P-056** 次之（策略 + 门，无协议升级）。
3. **EXT-1P-055** 最后（协议 v11——爆炸半径最大；钉扫是主要风险）。

三部分各自可独立交付、可在 imac T4 环境独立验证。
