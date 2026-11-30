# 手机端扫一扫 · ① OTP 二维码绑定（设计待审）

日期：2026-11-30。用户令：「一些 OTP 的是二维码可以扫码绑定」。
依据：三端原生（禁 Flutter），共用 Rust 桥；desktop TOTP 已实现，mobile 有 `persona_totp_code` 但无扫码/绑定入口。

## 0. 现状（逐行实证）

- `cli/src/commands/totp/parse.rs`：`parse_otpauth_uri()` 已能解析 `otpauth://totp|hotp`（secret/issuer/account/algorithm/digits/period），可复用为纯核。
- `mobile/rust/src/business.rs:418`：`persona_totp_code(credential_id)` 已暴露（取码），但**没有** `persona_totp_enroll`（从 URI 建 TOTP 凭据）。
- `business.rs:257`：`persona_credential_create(payload)` 已有，payload 形状 `{identity_id,name,credential_type,security_level,credential_data}`——凭据创建桥已具备，缺的是 otpauth→credential_data 转换与相机入口。
- iOS/Android/鸿蒙三端零扫码代码（相机权限/二维码解析均无）。

## 1. 设计（分层）

### Rust 纯核（共用，一次实现三端受益）

1. 把 otpauth 解析从 CLI 私有模块（`cli/src/commands/totp/parse.rs`）**提升为 `persona_core::crypto::totp::parse_otpauth_uri`**——CLI 改为调用共用函数，删除私有副本。
2. 新增桥函数 `persona_totp_enroll(uri, identity_id, name?) -> {ok,credential_id}`：
   - 调共用 parse → 校验 secret base32 合法/算法白名单（SHA1/SHA256/SHA512）/digits 6-8/period 15-120；
   - 构造 TOTP 凭据 `credential_data`（与 desktop 加密信封同形状，密钥不出 Rust），走 `service.create_credential`；
   - **secret 只在 Rust 内**，URI 字符串不过日志/不落盘 plaintext；HOTP 明确拒绝（手机端只支持 TOTP，避免 counter 同步复杂度）。
3. 返回凭据 id 给 UI，UI 立刻调 `persona_totp_code` 显示首个验证码——“扫码即出码”闭环。

### 三端原生 UI（各自实现，共用语义）

| 端      | 扫码 API                                                                                                  | 权限                       | UI                                                   |
| ------- | --------------------------------------------------------------------------------------------------------- | -------------------------- | ---------------------------------------------------- |
| iOS     | `AVCaptureSession` + `AVCaptureMetadataOutput`（AVMetadataObjectTypeQRCode）                              | `NSCameraUsageDescription` | SwiftUI 全屏扫码页，扫到 `otpauth://` 调桥，失败提示 |
| Android | ML Kit Barcode Scanning（`BarcodeScanner`/`QR_CODE`）                                                     | `CAMERA`                   | Kotlin 相机预览页，同语义                            |
| 鸿蒙    | `@ohos.multimedia.camera` + `@ohos.multimedia.image` 条码解析（若系统不支持则降为相册选图解析，注明限制） | `ohos.permission.CAMERA`   | ArkTS 页                                             |

统一行为：扫码结果只接受 `otpauth://totp/...`；其他内容提示“非 OTP 二维码”；用户确认后写入（尊重用户确认，不静默建条目）；相机拒绝时给“手动输入密钥”兜底入口（复用同一 parse 核）。

## 2. 安全

- 二维码内容可能来自不可信源：secret 只进加密信封，UI 不回显明文 secret；
- 不自动跳转/自动写入，必须用户点确认；
- 相机权限申请失败/被拒不阻塞其他功能；
- 所有桥调用沿用 `{ok,error}` 信封，错误文案 l10n。

## 3. 验收

1. 共用 parse 单测：把 CLI 现有 parse 测试迁移到 core，CLI/手机两端同一实现；
2. `persona_totp_enroll` 单测：合法 URI→凭据创建+取码一致、HOTP/畸形 URI 拒绝、secret 不外泄；
3. 三端真机：扫标准 `otpauth://` 二维码→出 6 位码→与 CLI `persona totp codes` 同码（T=同一 30s 窗）；截图证据落 `docs/acceptance-evidence/QR-ENROLL/`；
4. 权限拒绝路径有手动输入兜底。

## 4. 不做（本单）

- 不做 HOTP、不做批量导入、不做桌面端扫码（桌面有键盘，手动/CLI 足够）。
