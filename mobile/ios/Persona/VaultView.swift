import SwiftUI

/// 数据 tab: credential metadata browser, same as the Android Data tab. The
/// list comes from persona_credential_search("") — metadata only, no
/// decryption; tapping a row opens the detail view, which decrypts on demand.
struct VaultView: View {
    @EnvironmentObject private var model: SessionModel
    @State private var credentials: [CredentialSummary] = []
    @State private var loadError: String?

    var body: some View {
        NavigationStack {
            List {
                if let loadError {
                    Section {
                        Label(loadError, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                    }
                } else if credentials.isEmpty {
                    Section {
                        Text("暂无凭据。条目经扩展/桌面端创建后同步至此。")
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Section("共 \(credentials.count) 条凭据") {
                        ForEach(credentials) { item in
                            NavigationLink(value: item) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.name)
                                    if !item.meta.isEmpty {
                                        Text(item.meta)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("数据")
            .navigationDestination(for: CredentialSummary.self) { item in
                CredentialDetailView(credential: item)
            }
        }
        .onAppear(perform: reload)
        .onChange(of: model.reloadTick) { _ in reload() }
    }

    private func reload() {
        DispatchQueue.global(qos: .userInitiated).async {
            let envelope = PersonaBridge.parseBusiness(
                PersonaBridge.credentialSearch(query: ""))
            DispatchQueue.main.async {
                if envelope.ok, let items = envelope.array {
                    credentials = items.map { CredentialSummary($0) }.filter { !$0.id.isEmpty }
                    loadError = nil
                } else {
                    loadError = envelope.error ?? "未知错误"
                }
                model.credentialCount = credentials.count
            }
        }
    }
}

/// Metadata row model decoded from the search envelope (null-tolerant; the
/// same fields the Android Data tab renders: name / username / credential_type).
struct CredentialSummary: Hashable, Identifiable {
    let id: String
    let name: String
    let username: String
    let credentialType: String

    init(_ item: [String: Any]) {
        id = item["id"] as? String ?? ""
        name = item["name"] as? String ?? "(未命名)"
        username = (item["username"] as? String) ?? ""
        credentialType = (item["credential_type"] as? String) ?? ""
    }

    var meta: String {
        [username, credentialType].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}
