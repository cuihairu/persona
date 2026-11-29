import SwiftUI

/// Credential detail: decrypts the payload via persona_credential_data on
/// first appearance (sensitive + blocking — runs off the main thread) and
/// renders the externally tagged payload generically ({"Password": {...}} →
/// variant name + fields). TwoFactor payloads additionally get a live TOTP
/// code from persona_totp_code. Secret-looking fields stay masked until
/// tapped, per the desktop's masking standard.
struct CredentialDetailView: View {
    let credential: CredentialSummary

    @State private var variant = ""
    @State private var fields: [FieldRow] = []
    @State private var loadError: String?
    @State private var revealed: Set<String> = []
    @State private var totp: TotpDisplay?
    @State private var totpError: String?

    struct FieldRow: Identifiable {
        let id: String
        let label: String
        let value: String
        let secret: Bool
    }

    struct TotpDisplay {
        let code: String
        let remainingSeconds: Int
    }

    /// Payload keys holding secret material; masked until tapped.
    private static let secretKeys: Set<String> = [
        "password", "mnemonic_phrase", "private_key", "secret", "api_key", "answer",
    ]

    /// Chinese labels for the common payload keys; unknown keys show as-is.
    private static let labels: [String: String] = [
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
        .onAppear(perform: load)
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
            if let totp {
                HStack {
                    Text(totp.code)
                        .font(.title2.monospaced())
                        .textSelection(.enabled)
                    Spacer()
                    Text("\(totp.remainingSeconds)s")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Button("刷新") { refreshTotp() }
            }
            if let totpError {
                Text("生成失败：\(totpError)").foregroundStyle(.red)
            }
        }
    }

    private func load() {
        DispatchQueue.global(qos: .userInitiated).async {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.credentialData(credentialId: credential.id))
            var parsedVariant = ""
            var parsedFields: [FieldRow] = []
            if envelope.ok, let payload = envelope.object,
               let key = payload.keys.first,
               let inner = payload[key] as? [String: Any] {
                parsedVariant = key
                for (fieldKey, value) in inner {
                    let text = Self.displayValue(value)
                    parsedFields.append(FieldRow(
                        id: fieldKey,
                        label: Self.labels[fieldKey] ?? fieldKey,
                        value: text,
                        secret: Self.secretKeys.contains(fieldKey)))
                }
                parsedFields.sort { $0.id < $1.id }
            }
            let failure = envelope.ok ? nil : (envelope.error ?? "未知错误")
            DispatchQueue.main.async {
                variant = parsedVariant
                fields = parsedFields
                loadError = failure
                if parsedVariant == "TwoFactor" { refreshTotp() }
            }
        }
    }

    /// Scalar values render directly; list-of-dict payloads (e.g.
    /// security_questions) collapse to one "key: value" line per entry.
    private static func displayValue(_ value: Any) -> String {
        switch value {
        case let s as String: return s
        case let n as Int: return String(n)
        case let b as Bool: return b ? "true" : "false"
        case let arr as [Any]:
            return arr.compactMap { item -> String? in
                guard let dict = item as? [String: Any] else { return nil }
                let parts = dict
                    .sorted { $0.key < $1.key }
                    .map { "\($0.key): \(displayValue($0.value))" }
                return parts.isEmpty ? nil : parts.joined(separator: " · ")
            }
            .joined(separator: "\n")
        default: return ""
        }
    }

    private func refreshTotp() {
        DispatchQueue.global(qos: .userInitiated).async {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.totpCode(credentialId: credential.id))
            DispatchQueue.main.async {
                if envelope.ok, let data = envelope.object,
                   let code = data["code"] as? String {
                    totp = TotpDisplay(
                        code: Self.formatCode(code),
                        remainingSeconds: data["remaining_seconds"] as? Int ?? 0)
                    totpError = nil
                } else {
                    totp = nil
                    totpError = envelope.error ?? "未知错误"
                }
            }
        }
    }

    /// Group 6-digit codes as "123 456" for readability; any other length
    /// shows as-is.
    private static func formatCode(_ code: String) -> String {
        guard code.count == 6,
              let mid = code.index(code.startIndex, offsetBy: 3,
                                   limitedBy: code.endIndex)
        else { return code }
        return String(code[..<mid]) + " " + String(code[mid...])
    }
}
