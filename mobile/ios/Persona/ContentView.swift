import SwiftUI

/// Session state shared by the lock screen and the business tabs.
final class SessionModel: ObservableObject {
    @Published var status = ""
    @Published var unlocked = false
    @Published var busy = false
    @Published var credentialCount = 0
    @Published var reloadTick = 0

    let bridgeVersion = PersonaBridge.version

    static let dbURL = URL.documentsDirectory.appendingPathComponent("persona.db")

    /// Open the persisted vault on this process's first authentication.
    /// Subsequent unlocks can reuse the initialized Rust service.
    var serviceOpened = false
    var sessionRevision = 0
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = SessionModel()
    @State private var masterPassword = ""
    @State private var vaultExists = FileManager.default.fileExists(atPath: SessionModel.dbURL.path)
    @State private var sessionChecked = false

    var body: some View {
        Group {
            if scenePhase != .active || !sessionChecked {
                // Removing the vault views also drops their decrypted display state.
                Color(uiColor: .systemBackground).ignoresSafeArea()
            } else if model.unlocked {
                TabView {
                    VaultView()
                        .tabItem { Label("数据", systemImage: "key.horizontal.fill") }
                    ToolsView()
                        .tabItem { Label("工具", systemImage: "wrench.and.screwdriver.fill") }
                    SettingsView()
                        .tabItem { Label("设置", systemImage: "gearshape.fill") }
                }
                .environmentObject(model)
            } else {
                lockScreen
            }
        }
        .onChange(of: scenePhase) { phase in
            if phase != .active {
                sessionChecked = false
                masterPassword = ""
            }
        }
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            await observeSession()
        }
    }

    private var lockScreen: some View {
        Form {
            Section {
                Text(model.status.isEmpty ? "桥已连通 · persona \(model.bridgeVersion)" : model.status)
                    .font(.footnote)
            }
            Section("主密码") {
                SecureField("主密码", text: $masterPassword)
                Button(vaultExists ? "解锁" : "创建保险库", action: submit)
                    .disabled(model.busy)
            }
        }
    }

    @MainActor
    private func observeSession() async {
        while !Task.isCancelled {
            if !model.busy && (model.unlocked || !sessionChecked) {
                let revision = model.sessionRevision
                let unlocked = await Task.detached(priority: .userInitiated) {
                    PersonaBridge.isUnlocked
                }.value
                guard !Task.isCancelled else { return }
                if !model.busy && model.sessionRevision == revision {
                    if model.unlocked && !unlocked {
                        model.status = "会话已锁定，请重新解锁"
                    }
                    model.unlocked = unlocked
                    sessionChecked = true
                }
            }
            do {
                try await Task.sleep(for: .seconds(1))
            } catch {
                return
            }
        }
    }

    private func submit() {
        guard !model.busy else { return }
        guard !masterPassword.isEmpty else {
            model.status = "请输入主密码"
            return
        }
        let password = masterPassword
        let serviceOpened = model.serviceOpened
        let action = vaultExists ? "解锁" : "创建保险库"
        masterPassword = ""
        model.sessionRevision += 1
        model.busy = true
        model.status = "\(action)中…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = serviceOpened
                ? PersonaBridge.serviceUnlock(masterPassword: password)
                : PersonaBridge.serviceInit(dbPath: SessionModel.dbURL.path, masterPassword: password)
            DispatchQueue.main.async {
                model.busy = false
                switch result {
                case .success:
                    vaultExists = true
                    model.serviceOpened = true
                    model.unlocked = true
                    model.status = "\(action)成功"
                case .failure(let error):
                    model.status = "\(action)失败：\(error.localizedDescription)"
                }
            }
        }
    }
}
