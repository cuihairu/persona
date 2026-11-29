import SwiftUI
import UIKit

/// Session-wide state shared by the lock screen and the three business tabs
/// (数据/工具/设置) — the SwiftUI counterpart of Android MainActivity's header
/// status + tab switch. Vault FFI calls block on the native runtime (KDF,
/// SQLite), so every bridge call runs on a background queue and hops back to
/// the main thread for UI updates.
final class SessionModel: ObservableObject {
    @Published var status = "正在加载 persona 桥…"
    @Published var unlocked = false
    @Published var bridgeVersion = "未知"
    @Published var credentialCount = 0
    /// Bumped by the Tools tab's reload button; the Data tab observes it.
    @Published var reloadTick = 0

    static let dbURL: URL = FileManager.default
        .urls(for: .documentDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("persona.db")

    func refreshUnlockState() {
        unlocked = PersonaBridge.isUnlocked
    }
}

/// Root switch: lock screen (init/unlock) before unlock, three-tab business
/// area after — same shape as the Android app. The credential vault lives in
/// 数据， diagnostics and the server login-awareness surface in 设置.
struct ContentView: View {
    @StateObject private var model = SessionModel()
    @State private var masterPassword = ""

    var body: some View {
        if model.unlocked {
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

    private var lockScreen: some View {
        Form {
            Section {
                Text(model.status).font(.footnote)
            }
            Section("主密码") {
                SecureField("主密码", text: $masterPassword)
                Button("初始化 / 首次建户") { submit(initial: true) }
                Button("解锁") { submit(initial: false) }
            }
        }
        .onAppear {
            model.bridgeVersion = PersonaBridge.version
            model.status = "桥已连通 · persona \(model.bridgeVersion)"
            model.refreshUnlockState()
        }
    }

    private func submit(initial: Bool) {
        guard !masterPassword.isEmpty else {
            model.status = "请输入主密码"
            return
        }
        let password = masterPassword
        masterPassword = ""
        model.status = initial ? "初始化中…" : "解锁中…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = initial
                ? PersonaBridge.serviceInit(dbPath: SessionModel.dbURL.path,
                                            masterPassword: password)
                : PersonaBridge.serviceUnlock(masterPassword: password)
            DispatchQueue.main.async {
                switch result {
                case .success:
                    model.status = initial ? "初始化成功（已解锁）" : "解锁成功"
                case .failure(let error):
                    model.status = "\(initial ? "初始化" : "解锁")失败：\(error)"
                }
                model.refreshUnlockState()
            }
        }
    }
}
