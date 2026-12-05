import SwiftUI

/// Credential detail: decrypts the payload via persona_credential_data on
/// first appearance (sensitive + blocking — runs off the main thread) and
/// renders the externally tagged payload generically ({"Password": {...}} →
/// variant name + fields). TwoFactor payloads additionally get a live TOTP
/// code from persona_totp_code. Only recognized non-secret fields appear
/// in clear text by default.
struct CredentialDetailView: View {
    let credential: CredentialSummary

    @State private var variant = ""
    @State private var fields: [FieldRow] = []
    @State private var loadError: String?
    @State private var revealed: Set<String> = []
    @State private var totp: TotpDisplay?
    @State private var totpError: String?
    @State private var totpLoading = false
    @State private var totpRequest = 0

    struct FieldRow: Identifiable, Sendable {
        let id: String
        let label: String
        let value: String
        let secret: Bool
    }

    struct TotpDisplay: Sendable {
        let code: String
        let expiresAt: Date
    }

    /// Keep new fields and nested payloads masked until explicitly classified.
    private nonisolated static let clearTextKeys: Set<String> = [
        "email", "url", "username", "wallet_type", "public_key", "network",
        "key_type", "issuer", "account_name", "period", "digits", "algorithm",
        "cardholder_name", "bank_name", "card_type", "hostname", "port", "protocol",
        "provider", "version", "publisher", "seats",
    ]
    private nonisolated static let protectedWalletKeys: Set<String> = [
        "mnemonic_phrase", "private_key", "bip39_passphrase",
    ]

    /// Chinese labels for the common payload keys; unknown keys show as-is.
    private nonisolated static let labels: [String: String] = [
        "password": "密码", "email": "邮箱", "url": "网址", "username": "用户名",
        "notes": "备注", "wallet_type": "钱包类型", "mnemonic_phrase": "助记词",
        "private_key": "私钥", "public_key": "公钥", "api_key": "API 密钥",
        "card_number": "卡号", "cardholder": "持卡人", "expiry_month": "有效期（月）",
        "expiry_year": "有效期（年）", "cvv": "CVV", "issuer": "签发方",
        "account_name": "账户", "period": "周期（秒）", "digits": "位数",
        "algorithm": "算法", "content": "内容", "license_key": "许可密钥",
        "host": "主机", "port": "端口", "question": "问题", "answer": "答案",
        "secret_question": "安全问题", "security_questions": "安全问题",
    ]

    var body: some View {
        List {
            Section {
                LabeledContent("名称", value: credential.name)
                if !credential.credentialType.isEmpty {
                    LabeledContent("类型", value: credential.credentialType)
                }
            }
            if let loadError {
                Section {
                    Text(loadError).foregroundStyle(.red)
                }
            } else if !variant.isEmpty {
                Section("内容（\(variant)）") {
                    ForEach(fields) { fieldRow($0) }
                }
            }
            if variant == "TwoFactor" {
                totpSection
            }
        }
        .navigationTitle(credential.name)
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
        .task(id: totpRequest) {
            guard totpRequest > 0 else { return }
            await refreshTotp()
        }
    }

    @ViewBuilder
    private func fieldRow(_ row: FieldRow) -> some View {
        if row.value.isEmpty {
            EmptyView()
        } else if row.secret && !revealed.contains(row.id) {
            Button {
                revealed.insert(row.id)
            } label: {
                HStack {
                    Text(row.label).foregroundStyle(.secondary)
                    Spacer()
                    Text("••••••••").foregroundStyle(.tertiary)
                    Image(systemName: "eye").font(.caption)
                }
            }
            .buttonStyle(.plain)
        } else {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.label).font(.caption).foregroundStyle(.secondary)
                Text(row.value).textSelection(.enabled)
            }
        }
    }

    private var totpSection: some View {
        Section("动态验证码") {
            TimelineView(.periodic(from: .now, by: 0.25)) { timeline in
                if let totp, totp.expiresAt > timeline.date {
                    HStack {
                        Text(totp.code)
                            .font(.title2.monospaced())
                            .textSelection(.enabled)
                        Spacer()
                        let seconds = Int(ceil(totp.expiresAt.timeIntervalSince(timeline.date)))
                        Text("\(seconds)s")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } else if totp != nil {
                    Text("验证码已过期，请刷新").foregroundStyle(.secondary)
                }
            }
            Button(totpLoading ? "生成中…" : "刷新") { totpRequest += 1 }
                .disabled(totpLoading)
            if let totpError {
                Text("生成失败：\(totpError)").foregroundStyle(.red)
            }
        }
    }

    @MainActor
    private func load() async {
        let id = credential.id
        let result = await Task.detached(priority: .userInitiated) {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.credentialData(credentialId: id))
            var parsedVariant = ""
            var parsedFields: [FieldRow] = []
            if envelope.ok, let payload = envelope.object,
               let key = payload.keys.first,
               let inner = payload[key] as? [String: Any] {
                parsedVariant = key
                let hasItemPassword = inner["item_password_hash"] is String
                for (fieldKey, value) in inner {
                    guard fieldKey != "item_password_hash" else { continue }
                    if hasItemPassword && Self.protectedWalletKeys.contains(fieldKey) {
                        continue
                    }
                    let text = Self.displayValue(value)
                    parsedFields.append(FieldRow(
                        id: fieldKey,
                        label: Self.labels[fieldKey] ?? fieldKey,
                        value: text,
                        secret: !Self.clearTextKeys.contains(fieldKey) || value is [Any] || value is [String: Any]))
                }
                parsedFields.sort { $0.id < $1.id }
            }
            let failure = envelope.ok
                ? (parsedVariant.isEmpty ? "当前无法显示此凭据类型" : nil)
                : (envelope.error ?? "未知错误")
            return (parsedVariant, parsedFields, failure)
        }.value
        guard !Task.isCancelled else { return }
        revealed.removeAll()
        variant = result.0
        fields = result.1
        loadError = result.2
        if variant == "TwoFactor" { totpRequest += 1 }
    }

    /// Scalar values render directly; list-of-dict payloads (e.g.
    /// security_questions) collapse to one "key: value" line per entry.
    private nonisolated static func displayValue(_ value: Any) -> String {
        switch value {
        case let s as String: return s
        case let n as Int: return String(n)
        case let b as Bool: return b ? "true" : "false"
        case let arr as [Any]:
            return arr.map(displayValue).filter { !$0.isEmpty }.joined(separator: "\n")
        case let dict as [String: Any]:
            return dict.sorted { $0.key < $1.key }
                .map { "\($0.key): \(displayValue($0.value))" }
                .joined(separator: " · ")
        default: return ""
        }
    }

    @MainActor
    private func refreshTotp() async {
        totpLoading = true
        defer { totpLoading = false }

        let id = credential.id
        let response = await Task.detached(priority: .userInitiated) { () -> (code: TotpDisplay?, error: String?) in
            // Use the request start to bound the lifetime even if FFI is delayed.
            let started = floor(Date().timeIntervalSince1970)
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.totpCode(credentialId: id))
            guard envelope.ok, let data = envelope.object,
                  let code = data["code"] as? String,
                  let remaining = data["remaining_seconds"] as? Int, remaining > 0 else {
                return (nil, envelope.error ?? "未知错误")
            }
            let display = TotpDisplay(
                code: Self.formatCode(code),
                expiresAt: Date(timeIntervalSince1970: started + Double(remaining)))
            return (display, nil)
        }.value
        guard !Task.isCancelled else { return }

        totp = response.code
        totpError = response.error
    }

    /// Group 6-digit codes as "123 456" for readability; any other length
    /// shows as-is.
    private nonisolated static func formatCode(_ code: String) -> String {
        guard code.count == 6,
              let mid = code.index(code.startIndex, offsetBy: 3,
                                   limitedBy: code.endIndex)
        else { return code }
        return String(code[..<mid]) + " " + String(code[mid...])
    }
}
