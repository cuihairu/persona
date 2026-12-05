import SwiftUI

/// 工具 tab (Android parity): list reload + manual lock.
struct ToolsView: View {
    @EnvironmentObject private var model: SessionModel

    var body: some View {
        NavigationStack {
            Form {
                Section("操作") {
                    Button("重新加载凭据列表") {
                        model.reloadTick += 1
                        model.status = "凭据列表已刷新"
                    }
                    Button("锁定", role: .destructive) {
                        lock()
                    }
                    .disabled(model.busy)
                }
            }
            .navigationTitle("工具")
        }
    }

    private func lock() {
        guard !model.busy else { return }
        model.sessionRevision += 1
        model.busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let result = PersonaBridge.serviceLock()
            let unlocked = PersonaBridge.isUnlocked
            DispatchQueue.main.async {
                model.busy = false
                switch result {
                case .success:
                    model.status = "已锁定"
                case .failure(let error):
                    model.status = "锁定失败：\(error.localizedDescription)"
                }
                model.unlocked = unlocked
            }
        }
    }
}
