# Passkey 终局（终点认证因子）

> English | **中文**

一句话定位：persona 的第二设备批准收敛到 **WebAuthn passkey**——手机成为漫游认证器，其
断言结构性抗钓鱼。数字匹配是今天先行的过渡形态；passkey 是它的终点。

## 为什么数字匹配不是终点

[数字匹配](/zh/design/number-matching)用「输入发起方屏幕上的数字」止住了推送疲劳误批准。
它**防不住**的是**实时钓鱼**：攻击者与受害者通话/聊天/伪造登录页时，把受害者看到的数字
转述回去，受害者照输，攻击者即握有合法批准。Okta 与 Microsoft 自家的 number matching
文档都承认这条边界——数字证明的是「你看得见发起方屏幕」，不是「发起方屏幕是真的」。
根因在于：输入的数字不携带对请求方 **origin** 的绑定（密码学意义上的「谁在问」）。

## passkey 改变了什么

WebAuthn 断言对「请求 challenge **连同 RP 的 origin**（`rpId`）」签名，且设备只为凭证
注册过的 origin 签名。`attacker.example` 上的钓鱼页拿不到 `id.example.com` 认可的断言
——没有东西可供分心的用户转述。加上 user-presence / user-verification 标志，批准变成：
「这台设备、这个 origin、一次有意识的操作」——数字匹配只能社交近似、无法密码学证明的
性质。

这与[数字匹配安全边界表](/zh/design/number-matching#它防什么、不防什么-安全边界)的
规范性结论一致。

## 在 persona 中的形态

- **手机 = 漫游认证器。** 配对手机（已是数字匹配审批端、已持同步组的每设备 Ed25519
  子密钥）为其批准的 persona 账号注册 WebAuthn 凭证。原生 UI 归平台所有：
  iOS/Android/HarmonyOS 各自暴露自己的 passkey / WebAuthn API 面（persona 三端全部
  原生——无 Flutter/FFI 桥）。
- **RP 面已存在。** `core/src/crypto/passkey/` 携带 relying-party 原语（options/challenge
  生成、attestation 与断言的解析和验签——`verify_assertion` / `verify_attestation`）。
  OIDC Provider 直接消费它：passkey 登录替换数字匹配腿成为批准证明，并在
  [id_token](/zh/design/oidc-provider) 里记 `amr: ["passkey"]`——协议零改动，决策端点
  只需接受第二种证据形态。
- **双因子可共存。** 一组设备可以保留数字匹配作为兜底，支持 passkey 的手机直接断言；
  审计台账记录每次批准的 `amr`，迁移期的姿态可度量。

## 研究现状与计划

1. **协议**：core passkey 验签已落地（passkey 存储特性已在用）；扩展出批准用途的断言
   域分离（`persona-approve-v1`，对齐 `persona-nm-resp-1`）。
2. **服务端**：决策端点接受 WebAuthn 断言作为 NM 证据（同样的发起设备交叉核验，签名对
   注册凭证验证）。
3. **桌面**：pending 队列 UI 增加「手机已断言」状态；批准以断言到达时不再显示数字。
4. **移动原生 UI**（分平台）：passkey 创建与断言提示归移动原生批次；鸿蒙对齐是常设要求。

## 相关

- [数字匹配授权](/zh/design/number-matching)（被它终结的过渡形态）
- [OIDC Provider](/zh/design/oidc-provider)（记录 `amr` 的地方）
- [安全设计](/zh/design/security)
