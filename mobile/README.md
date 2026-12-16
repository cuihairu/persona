# persona mobile — 三端原生

iOS（Swift）/ Android（Kotlin）/ 鸿蒙（ArkTS）三端**原生**开发。**禁 Flutter 及一切跨平台 UI 中转层**；三端各自实现原生 UI，经平台标准 native 绑定共用同一套 Rust 桥（`rust/`）：

| 端 | UI | native 绑定 | 产物 |
|---|---|---|---|
| Android | Kotlin（View 体系） | JNI（`rust/src/jni_android.rs`，Android 平台标准机制） | `cdylib` → `libpersona_mobile.so` |
| iOS | Swift（SwiftUI） | C ABI（`staticlib` 直接链接） | `libpersona_mobile.a` |
| 鸿蒙 | ArkTS | NAPI（`libpersona_mobile_napi.so` 包装层） | `.so`（napi 模块） |

## 桥语义（三端一致）

- 入参：UTF-8 字符串（主密码、vault 路径、JSON 配置）。
- 出参：除 `persona_init`（int）、`persona_version`（字符串）、`persona_service_is_unlocked`（bool）外，一律 JSON `{"success":bool,"error":string|null}`。
- 生命周期：`service_init`（打开 vault → 迁移 → 首次建户或认证，成功即解锁）→ `service_unlock` / `service_lock` / `service_is_unlocked` → `shutdown`。
- 同步上报：`configure_sync`（config 一半即 fail-closed，url+token 都非空才启用）。
- 业务层（`{"ok":bool,"error"?,"data"?}` 信封，与生命周期层的 `success` 键名不同，用 `parseBusiness` 解析）：
  `persona_credential_search`（凭据全文检索，仅元数据）；`persona_credential_update`
  （元数据补丁：仅传字段变更，`""` 清空 url/username/notes）；`persona_credential_update_data`
  （替换密文 payload，用既有条目密钥重封，元数据不动）；`persona_generate_password`
  （纯计算，无需解锁；选项全默认=16 位全字符集，非法组合返回错误信封）。
- 远程登录感知层（同样 `{"ok",...}` 信封，PERSONA-MOBILE-002 / DEVALERT-001 联动；远程函数不触碰本地 vault 服务）：
  - `persona_remote_register_device(base_url, bearer, device_name, password)` — 引导令牌注册 SRP 设备；
  - `persona_remote_login(base_url, device_name, password)` — SRP 登录，**登录本身即设备指纹上报**（设备名 + 对端 IP + 时间落服务器台账）；`data` 含 `token`（15 分钟 TTL，仅内存持有）/`expires_in_secs`/`session_key_fingerprint`（裸 session_key 不过桥）；
  - `persona_remote_devices(base_url, token)` — 设备清单（服务器 JSON 原样透传在 `data`）。
- 数字匹配授权层（`{"ok",...}` 信封，docs/design/number-matching.md；审批方流程：verify_key→enroll→poll→open_challenge→sign→respond，告警走 alerts）：
  - `persona_nm_verify_key(group_key_b64, device_id)` — 由同步组密钥本地派生 Ed25519 NM 验签公钥（私钥不过桥）；
  - `persona_nm_enroll(base_url, token, verify_key)` — 公钥登记到中继（幂等替换）；
  - `persona_nm_poll(base_url, token)` — 审批收件箱轮询（`data.challenges` 透传）；
  - `persona_nm_open_challenge(group_key_b64, device_id, sealed_b64)` — E2EE 拆信封，返回 txid/digits/expires_at/context；宿主必须展示 context 并**强制键入数字**（禁 tap 批准）；
  - `persona_nm_sign(group_key_b64, device_id, txid, number, context_json, decision, same_device)` — 本地签名决定（approve|deny|panic）；
  - `persona_nm_respond(base_url, token, txid, payload, signature)` — 提交签名决定，`data.status` 为中继裁定；
  - `persona_nm_alerts(base_url, token)` — 「不是本人」告警拉取（读即消费）。

## 与 desktop 的功能基线（PERSONA-MOBILE-002，2026-11-28）

| 功能 | desktop | Android | iOS | 鸿蒙 |
|---|---|---|---|---|
| vault 初始化/解锁/锁定 | ✅ | ✅（模拟器实测） | ✅（桥同语义） | ❌ stub |
| 凭据列表（元数据浏览） | ✅ | ✅（search 列表 + 001 创建表单 + 002 元数据编辑） | ✅（数据 tab：search 列表 + 条目详情解密视图，无增删改 UI） | ❌ |
| 凭据增删改/密码生成 | ✅ | ⚠️（2026-12-05：创建/元数据编辑/生成器已接，`b6dba93`·`ff46875`·`4a95d55`；delete 与 update_data（密码/url/secret 改写）宿主 UI 未接） | ❌（iOS 宿主增删改 UI 未接；详情解密经 persona_credential_data） | ❌ |
| 系统 Autofill 服务 | —（web 填充由浏览器扩展承担） | ✅（004：锁定拒填门禁，模拟器实测） | ❌ | ❌ 平台不支持（007：系统保险箱无第三方供体 API，见下） |
| 生物识别解锁 | ✅（Windows Hello / Touch ID 平台适配） | ⚠️（005：Android Keystore + BiometricPrompt 已接入，待设备验证） | ❌（等待 macOS/Xcode） | ⚠️（008：HUKS + UserAuth 已接入，待设备验证） |
| 服务器登录感知（注册/SRP 登录/设备清单） | ✅（CLI/服务器侧） | ✅（模拟器实测，herald 告警闭环） | ⚠️ 桥+UI 已就位（设置 tab：`Persona.h`/`PersonaBridge.swift`/`SettingsView.swift`，待 macOS 构建验收） | ❌ |
| 同步上报（configure_sync） | ✅ | ✅（桥就位） | ✅ | ❌ |
| 自动锁定/超时策略 | ✅ | ❌ | ❌ | ❌ |

（基线表 2026-11-28 立，2026-12-16 按 Android 001–004 与 005、Harmony 003–008 进度刷新；两端生物识别仍待真实设备验证。）

### 鸿蒙系统填充能力对照（MOBILE-HARMONY-007，2026-12-06 文档级对照）

目标版本 HarmonyOS 6.0（`compatibleSdkVersion: 6.0.0(20)`，harmony/build-profile.json5）。
系统填充 = 「密码保险箱」（密码自动填充服务，API 12 起提供，当前版本文档未变），
**凭证存在系统自建保险箱内（关键资产存储 Asset Store Kit + 统一用户认证），不在第三方库**：

- **应用侧只有消费面**：ArkUI `TextInput` 标注 `InputType.USER_NAME / Password / NUMBER_PASSWORD / NEW_PASSWORD`（+ `enableAutoFill`、`passwordRules`）、ArkWeb 表单规格（静态 form、单一 password input、`autocomplete="username"`）。应用只负责标注自己的输入框，保存/填充/强密码生成全部由系统保险箱完成（用户侧开关「自动填充和保存」+ 锁屏密码/生物认证门）。
- **无供体 API**：官方文档族（passwordvault-overview / -quick-adaptation / -save / -update / -autofill / -custom-layout / -special-scenarios）全部是「应用适配自己登录界面」的消费侧指南，不存在「第三方密码库/填充供体接入」的 API 或权限面；系统入口只出系统保险箱自己的条目。
- **结论与执行条件（MOBILE-HARMONY-009）**：按现验收口径（「系统入口能选择测试条目并填入登录页」）**平台不支持，009 在华为开放第三方供体 API 前不可执行**；重启条件 = API 版本升级时复查官方文档族是否新增供体接入面。第三方输入法是相邻但不同构的通道（非本单所指「系统入口」，且与 persona 本地桥进程形态不匹配），不作为替代路径。
- 实机约束：消费面验收（若未来做）需真机或 DevEco 模拟器 + 用户开启保险箱开关；本结论为 API 表面事实，不依赖实机。

来源（2026-12-06 取证）：developer.huawei.com/consumer/cn/doc/harmonyos-guides/{passwordvault-overview, passwordvault-quick-adaptation, passwordvault-autofill-acc-password} 及 doccenter-capabilities/passwordvault-apps.md。

iOS 构建走 imac（P1）；鸿蒙 napi 层 P2 设计先行。

## 各端构建

### Android

```bash
export ANDROID_NDK_HOME=/home/cui/android-sdk/ndk/28.2.13676358   # cargo ndk 需要
cargo ndk -t arm64-v8a -t x86_64 build -p persona-mobile --release
cp target/aarch64-linux-android/release/libpersona_mobile.so \
   mobile/android/app/src/main/jniLibs/arm64-v8a/
cp target/x86_64-linux-android/release/libpersona_mobile.so \
   mobile/android/app/src/main/jniLibs/x86_64/        # x86_64 供模拟器实测
cd mobile/android && ./gradlew :app:assembleDebug
# 模拟器 E2E（2026-11-28 实测配方）：AVD 无设备配置直建；宿主机服务从模拟器
# 内以 10.0.2.2 访问；软键盘会顶滚 ScrollView，逐字段 dump 后再取坐标点击；
# 全新服务器上第一台设备按设计不告警（视为操作者本人），第二台新设备触发
# [warning] New device login。
```

CI 的 Android job 只打包 arm64，并用 `assembleNightly` 生成调试签名的内部验收包。
`assembleRelease` 默认生成未签名包。正式签名通过环境变量
`PERSONA_ANDROID_KEYSTORE`、`PERSONA_ANDROID_STORE_PASSWORD`、
`PERSONA_ANDROID_KEY_ALIAS` 和 `PERSONA_ANDROID_KEY_PASSWORD` 配置。
验收登录页只随 Debug 包构建。

正式自动填充使用 Android 12 及以上系统的 App Links 验证状态，仅匹配条目中明确保存的 HTTPS 域名。
表单需声明自动填充提示。没有系统验证的目标（包括尚未能验证的浏览器页面）不会获得候选。
调试包内可给测试条目设置
`https://persona-autofill.test`，然后使用内置测试登录页验证选择、重新认证和填充。
旧版条目的用户名若只保存在加密的 email 字段，可在编辑表单中重新保存用户名。

### iOS

需 macOS + Xcode（Linux 无法构建验证；**注意 imac 是 Windows+WSL2 主机，不能构建 iOS**——
需真正的 macOS 环境。Swift 桥/UI/信封测试已就位：锁定面 + 数据（凭据列表与
详情解密/TOTP）/工具（重载、锁定）/设置（桥诊断 + 服务器登录感知）三 tab，
与 Android 同构；静态库链接与 `xcodebuild test` 验收待 macOS 硬件）：

```bash
# 从仓库根目录执行。下例构建 Apple Silicon 模拟器用的静态库。
rustup target add aarch64-apple-ios-sim
cargo build --locked -p persona-mobile --release --target aarch64-apple-ios-sim
cd mobile/ios
xcodegen gen
open Persona.xcodeproj
```

在 Xcode 选择 Persona scheme 和已安装的 iOS 模拟器，运行 App 或执行 Product → Test。
Intel Mac 模拟器使用 Rust 目标 `x86_64-apple-ios`。真机构建使用
`aarch64-apple-ios`，并需要在 Xcode 配置设备签名。

### 鸿蒙

先用 HarmonyOS SDK 的 Native 工具链构建 Rust 库和 N-API 适配器。Windows / PowerShell：

```powershell
rustup target add aarch64-unknown-linux-ohos x86_64-unknown-linux-ohos
$env:DEVECO_SDK_HOME = "$env:LOCALAPPDATA\Huawei\Sdk"
./mobile/harmony/build-native.ps1
```

默认构建 arm64 真机与 x86_64 模拟器产物。只构建一个 ABI 时可传 `-Abi arm64-v8a`
或 `-Abi x86_64`。也可以直接设置 `OHOS_NATIVE_SDK` 指向 SDK 的
`default/openharmony/native` 目录。脚本会将 Rust `mobile-ffi` 与 N-API `.so` 放入
`mobile/harmony/entry/libs/<abi>`，之后在 `mobile/harmony` 下打包 HAP：

```powershell
$env:DEVECO_SDK_HOME = "$env:LOCALAPPDATA\Huawei\Sdk"
Set-Location mobile/harmony
& "$env:DEVECO_SDK_HOME\tools\hvigor\bin\hvigorw.bat" -p entry assembleHap
```

Linux / macOS 可继续使用 shell 脚本：

```bash
rustup target add aarch64-unknown-linux-ohos x86_64-unknown-linux-ohos
OHOS_NATIVE_SDK=/path/to/sdk/native ./mobile/harmony/build-native.sh arm64-v8a x86_64
```

脚本把两套 ABI 的 `libpersona_mobile.so` 和 `libpersona_bridge.so` 放入
`mobile/harmony/entry/libs`。在不同机器打包时，将该目录随源码复制到 DevEco 工程。
使用 DevEco Studio 打开 `mobile/harmony`，同步 OHPM 依赖后构建 HAP。
真机包在 DevEco 的签名配置中选用该设备对应的证书和 profile，签名材料保存在本地。
当前 N-API 接口覆盖版本、打开保险库、解锁、锁定和会话状态。凭据等业务页面见移动端待办。

## 历史

2026-10-02 起 Flutter 壳整体移除（唯一提交过的是壳 + 每日 APK 链路，无业务功能），原生三端自此为唯一移动路线。
