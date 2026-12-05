import SwiftUI
import UIKit

/// 设置 tab (Android parity): bridge/vault diagnostics + the server
/// login-awareness surface (SRP register / login / device list). The remote
/// FFI blocks on the native tokio runtime — every call runs on a background
/// queue and hops back to the main thread for UI updates.
struct SettingsView: View {
    @EnvironmentObject private var model: SessionModel

    @State private var remoteServer = ""
    @State private var remoteBootstrap = ""
    @State private var remoteDevice = SettingsView.defaultDeviceName
    @State private var remotePassword = ""
    @State private var remoteStatus = ""
    @State private var remoteSession: (base: String, token: String)?
    @State private var deviceLines: [String] = []

    /// Default device name identifies this device in the server's
    /// login-awareness ledger (PERSONA-DEVALERT-001); sanitized to the
    /// charset the server's device-name validator accepts.
    private static let defaultDeviceName: String = {
        let cleaned = ("ios-" + UIDevice.current.name)
            .replacingOccurrences(of: "[^A-Za-z0-9._-]", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return String(cleaned.prefix(48))
    }()

    var body: some View {
        NavigationStack {
            Form {
                Section("桥 / 保险库") {
                    LabeledContent("桥状态", value: "已连通")
                    LabeledContent("桥版本", value: model.bridgeVersion)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("保险库路径").font(.caption).foregroundStyle(.secondary)
                        Text(SessionModel.dbURL.path)
                            .font(.caption2)
                            .textSelection(.enabled)
                    }
                    LabeledContent("凭据数", value: "\(model.credentialCount)")
                }
                Section("服务器登录感知（登录即上报设备指纹）") {
                    TextField("服务器地址（HTTPS）", text: $remoteServer)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                    SecureField("引导令牌（bootstrap Bearer）", text: $remoteBootstrap)
                        .textInputAutocapitalization(.never)
                    TextField("设备名", text: $remoteDevice)
                        .textInputAutocapitalization(.never)
                    SecureField("设备密码", text: $remotePassword)
                    HStack {
                        Button("注册设备") { remoteRegister() }
                        Button("SRP 登录") { remoteLogin() }
                        Button("刷新设备清单") { refreshRemoteDevices() }
                    }
                    .buttonStyle(.borderless)
                    if !remoteStatus.isEmpty {
                        Text(remoteStatus).font(.footnote)
                    }
                    ForEach(deviceLines, id: \.self) { line in
                        Text(line).font(.caption)
                    }
                }
            }
            .navigationTitle("设置")
        }
    }

    // ---- Remote auth (PERSONA-MOBILE-002): the mobile side of the server's
    // login-awareness surface — an SRP login IS the fingerprint report. ----

    /// Validated input tuple; empty strings mean the user did not fill them yet.
    private var normalizedRemoteInputs: (base: String, name: String, pass: String) {
        (remoteServer.trimmingCharacters(in: .whitespaces)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/")),
         remoteDevice.trimmingCharacters(in: .whitespaces),
         remotePassword)
    }

    private func remoteRegister() {
        let (base, name, pass) = normalizedRemoteInputs
        let bearer = remoteBootstrap.trimmingCharacters(in: .whitespaces)
        guard !base.isEmpty, !bearer.isEmpty, !name.isEmpty, !pass.isEmpty else {
            remoteStatus = "请填写服务器地址、引导令牌、设备名与设备密码"
            return
        }
        remoteStatus = "注册中…"
        DispatchQueue.global(qos: .userInitiated).async {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.remoteRegisterDevice(baseUrl: base, bearer: bearer,
                                                   deviceName: name, password: pass))
            DispatchQueue.main.async {
                remoteStatus = envelope.ok
                    ? "设备已注册：\((envelope.object?["device"] as? String) ?? name)（密码即 SRP 登录密码）"
                    : "注册失败：\(envelope.error ?? "未知错误")"
            }
        }
    }

    private func remoteLogin() {
        let (base, name, pass) = normalizedRemoteInputs
        guard !base.isEmpty, !name.isEmpty, !pass.isEmpty else {
            remoteStatus = "请填写服务器地址、设备名与设备密码"
            return
        }
        remoteSession = nil
        deviceLines = []
        remoteStatus = "登录中…"
        DispatchQueue.global(qos: .userInitiated).async {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.remoteLogin(baseUrl: base, deviceName: name, password: pass))
            DispatchQueue.main.async {
                guard envelope.ok, let data = envelope.object,
                      let token = data["token"] as? String, !token.isEmpty else {
                    remoteStatus = "登录失败：\(envelope.error ?? "未知错误")"
                    return
                }
                remoteSession = (base, token)
                let expires = data["expires_in_secs"] as? Int ?? 0
                let fingerprint = (data["session_key_fingerprint"] as? String ?? "").prefix(12)
                remoteStatus = "SRP 登录成功：\(name)（指纹已上报 · 令牌 \(expires)s · 会话 \(fingerprint)…）"
                refreshRemoteDevices()
            }
        }
    }

    private func refreshRemoteDevices() {
        guard let session = remoteSession, session.base == normalizedRemoteInputs.base else {
            remoteStatus = "先 SRP 登录拿到令牌，再刷新设备清单"
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.remoteDevices(baseUrl: session.base, token: session.token))
            DispatchQueue.main.async {
                guard remoteSession?.token == session.token,
                      normalizedRemoteInputs.base == session.base else { return }
                guard envelope.ok, let devices = envelope.devices else {
                    remoteStatus = "设备清单获取失败：\(envelope.error ?? "未知错误")"
                    return
                }
                deviceLines = devices.map { d in
                    "\(d["device"] as? String ?? "?") · \(d["last_ip"] as? String ?? "-") · " +
                        "\(d["last_geo"] as? String ?? "-") · ok=\(d["ok_count"] as? Int ?? 0)" +
                        " · fail=\(d["fail_count"] as? Int ?? 0)"
                }
                remoteStatus = "设备清单（\(devices.count) 台）"
            }
        }
    }
}
