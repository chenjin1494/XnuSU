// SPDX-License-Identifier: MIT
// Installed app & core system service picker backed by xnusud LIST_APPS RPC.
import SwiftUI

struct AppPickerSheet: View {
    @ObservedObject var store: XnuSUStore
    @Environment(\.dismiss) private var dismiss
    let onSelect: (AppEntry) -> Void

    @State private var apps: [AppEntry] = []
    @State private var loading = true
    @State private var errorMsg: String?
    @State private var searchText = ""
    @State private var showSystem = false

    private var filtered: [AppEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return apps.filter { item in
            if !showSystem && item.isSystem { return false }
            if q.isEmpty { return true }
            return item.name.localizedCaseInsensitiveContains(q) ||
                item.bundleId.localizedCaseInsensitiveContains(q) ||
                item.execPath.localizedCaseInsensitiveContains(q)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Toggle("显示系统应用与核心服务", isOn: $showSystem)
                }
                if loading {
                    Section {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text("正在扫描已安装应用并读取 Mach-O CDHash...")
                                .font(.subheadline)
                        }
                    }
                } else if let err = errorMsg {
                    Section {
                        Text("扫描失败：\(err)").foregroundStyle(.red)
                    }
                } else if filtered.isEmpty {
                    Section {
                        Text("没有匹配的应用。").foregroundStyle(.secondary)
                    }
                } else {
                    Section("匹配结果（\(filtered.count)）") {
                        ForEach(filtered) { app in
                            Button {
                                onSelect(app)
                                dismiss()
                            } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(app.name).font(.headline).foregroundStyle(.primary)
                                        if app.isSystem {
                                            Text("系统")
                                                .font(.caption2.bold())
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color.orange.opacity(0.16), in: Capsule())
                                                .foregroundStyle(.orange)
                                        }
                                        Spacer()
                                        Text(!app.cdhash.isEmpty ? "含 CDHash" : (app.isSystem ? "Signing ID" : "无签名"))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    if !app.bundleId.isEmpty {
                                        Text(app.bundleId)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(app.execPath)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.tertiary)
                                        .lineLimit(2)
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "搜索应用名、Bundle ID 或路径")
            .navigationTitle("选择已安装应用")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
            .task {
                let res = await store.fetchInstalledApps()
                apps = res.apps
                errorMsg = res.error
                loading = false
            }
        }
    }
}
