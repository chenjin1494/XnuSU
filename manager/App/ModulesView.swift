// SPDX-License-Identifier: MIT
import SwiftUI
import UniformTypeIdentifiers

struct ModulesView: View {
    @ObservedObject var store: XnuSUStore
    @State private var removeTarget: ModuleDiskItem?
    @State private var searchText = ""
    @State private var showInstaller = false
    @State private var confirmRespring = false
    @State private var confirmReboot = false
    @State private var actionTitle = ""
    @State private var actionOutput = ""
    @State private var actionExitCode: Int32 = 0
    @State private var showActionSheet = false
    @State private var actionBusyId: String?
    @State private var webTarget: ModuleDiskItem?
    @State private var updateResult: ModuleUpdateInfo?
    @State private var updateError: String?
    @State private var showUpdateAlert = false
    @State private var updateCheckingId: String?

    private var filteredModules: [ModuleDiskItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if q.isEmpty { return store.diskModules }
        return store.diskModules.filter {
            $0.name.localizedCaseInsensitiveContains(q) ||
            $0.moduleId.localizedCaseInsensitiveContains(q) ||
            $0.description.localizedCaseInsensitiveContains(q)
        }
    }

    var body: some View {
        List {
            if store.pendingRestart && store.status.connected {
                Section {
                    VStack(alignment: .leading, spacing: 12) {
                        PanelTitle(title: "模块更改待生效", symbol: "clock.fill", color: .orange)
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 10) {
                                Button {
                                    confirmRespring = true
                                } label: {
                                    Text("重启 SpringBoard").fixedSize()
                                }
                                .buttonStyle(.borderedProminent)
                                Button(role: .destructive) {
                                    confirmReboot = true
                                } label: {
                                    Text("重启设备").fixedSize()
                                }
                                .buttonStyle(.bordered)
                                .tint(.red)
                            }
                            VStack(alignment: .leading, spacing: 10) {
                                Button {
                                    confirmRespring = true
                                } label: {
                                    Text("重启 SpringBoard").fixedSize()
                                }
                                .buttonStyle(.borderedProminent)
                                Button(role: .destructive) {
                                    confirmReboot = true
                                } label: {
                                    Text("重启设备").fixedSize()
                                }
                                .buttonStyle(.bordered)
                                .tint(.red)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                }
            }
            if !store.modHealthWarnings.isEmpty {
                Section("模块健康告警（\(store.modHealthWarnings.count)）") {
                    ForEach(store.modHealthWarnings) { w in
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: w.level == "error" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(w.level == "error" ? .red : .orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(w.moduleId).font(.caption.bold().monospaced())
                                Text(w.message).font(.caption)
                            }
                        }
                    }
                }
            }
            if store.installInProgress {
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("正在上传、校验并安装模块包...")
                            .font(.subheadline)
                    }
                }
            }
            Section {
                if let err = store.diskModulesError {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("沙盒/权限限制，暂无法直读模块目录")
                            .font(.subheadline.bold())
                        Text(err)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                } else if filteredModules.isEmpty {
                    ContentUnavailableView(
                        store.diskModules.isEmpty ? "尚未安装模块" : "没有匹配的模块",
                        systemImage: store.diskModules.isEmpty ? "shippingbox" : "magnifyingglass",
                        description: Text(store.diskModules.isEmpty
                            ? (store.status.connected ? "轻点加号导入 ZIP 安装包。" : "请先检查内核连接。")
                            : "试试其他模块名或 ID。")
                    )
                } else {
                    ForEach(filteredModules) { mod in
                        moduleRow(mod)
                    }
                }
            } header: {
                HStack {
                    Text("已安装模块 · \(filteredModules.count) / \(store.diskModules.count)")
                    if store.pendingModActions > 0 {
                        Spacer()
                        Text("待处理队列：\(store.pendingModActions)")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
            }

            Section("Tweak 过滤器（\(store.tweaks.count) · 版本 \(store.tweaksGen)）") {
                if let err = store.tweaksError {
                    Text("读取失败：\(err)").foregroundStyle(.red)
                } else if !store.status.connected {
                    Text("内核通道未连接").foregroundStyle(.secondary)
                } else if store.tweaks.isEmpty {
                    Text("当前无生效的 Tweak 过滤器。").foregroundStyle(.secondary)
                } else {
                    ForEach(store.tweaks) { tw in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(tw.moduleId).font(.headline.monospaced())
                                Spacer()
                                Text(tw.enabled ? (tw.requireAll ? "ALL 匹配" : "ANY 匹配") : "已停用")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            if !tw.bundles.isEmpty {
                                Text("Bundles: \(tw.bundles.joined(separator: ", "))")
                                    .font(.caption.monospaced())
                            }
                            if !tw.execs.isEmpty {
                                Text("Execs: \(tw.execs.joined(separator: ", "))")
                                    .font(.caption.monospaced())
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }

            Section("VFS 覆盖规则（\(store.overlays.count) · 版本 \(store.overlaysGen)）") {
                if let err = store.overlaysError {
                    Text("读取失败：\(err)").foregroundStyle(.red)
                } else if !store.status.connected {
                    Text("内核通道未连接").foregroundStyle(.secondary)
                } else if store.overlays.isEmpty {
                    Text("当前无生效的 VFS Overlay 规则。").foregroundStyle(.secondary)
                } else {
                    ForEach(store.overlays) { ov in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(ov.moduleId).font(.subheadline.bold().monospaced())
                                Spacer()
                                Text("\(ov.scopeLabel) · P\(ov.priority)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Text(ov.virtualPath)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                            Text(ov.isWhiteout ? "→ <whiteout>" : "→ \(ov.realPath)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .managerList()
        .searchable(text: $searchText, prompt: "搜索模块名、ID 或简介")
        .task {
            store.fetchModHealth()
        }
        .sheet(isPresented: $showActionSheet) {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("退出码：\(actionExitCode)")
                            .font(.subheadline.bold().monospaced())
                            .foregroundStyle(actionExitCode == 0 ? .green : .red)
                        Text(actionOutput).consoleText()
                    }
                    .padding(16)
                }
                .background(ManagerStyle.canvas)
                .navigationTitle(actionTitle)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("完成") { showActionSheet = false }
                    }
                }
            }
        }
        .sheet(item: $webTarget) { mod in
            ModuleWebUIView(module: mod, store: store)
        }
        .alert("模块更新检查", isPresented: $showUpdateAlert) {
            Button("确定", role: .cancel) {}
        } message: {
            if let err = updateError {
                Text("检查失败：\(err)")
            } else if let info = updateResult {
                if info.hasUpdate {
                    Text("发现新版本 v\(info.version) (\(info.versionCode))\n\(info.changelog)\n请手动下载 ZIP 后导入安装（不自动后台下载）。\n\(info.zipUrl)")
                } else {
                    Text("当前已是最新版本（远端 v\(info.version) (\(info.versionCode))）。")
                }
            } else {
                Text("无更新信息。")
            }
        }
        .toolbar {
            if store.status.connected {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        showInstaller = true
                    } label: {
                        Label("安装模块", systemImage: "plus")
                    }
                    .disabled(store.installInProgress)
                }
            }
        }
        .fileImporter(
            isPresented: $showInstaller,
            allowedContentTypes: [.zip],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let first = urls.first {
                    store.installModuleZip(from: first)
                }
            case .failure(let err):
                store.bannerIsError = true
                store.bannerMessage = "选择安装包失败：\(err.localizedDescription)"
            }
        }
        .alert("重启 SpringBoard？", isPresented: $confirmRespring) {
            Button("取消", role: .cancel) {}
            Button("立即重启", role: .destructive) { store.requestRespring() }
        } message: {
            Text("将重新加载桌面与所有 SpringBoard Tweak 插件。")
        }
        .alert("重启设备？", isPresented: $confirmReboot) {
            Button("取消", role: .cancel) {}
            Button("确认重启", role: .destructive) { store.requestReboot() }
        } message: {
            Text("平板将立即执行整机重启。")
        }
        .alert("移除模块 \(removeTarget?.moduleId ?? "")？", isPresented: Binding(
            get: { removeTarget != nil },
            set: { if !$0 { removeTarget = nil } }
        )) {
            Button("取消", role: .cancel) { removeTarget = nil }
            Button("确认移除", role: .destructive) {
                if let target = removeTarget {
                    store.queueModuleAction(
                        moduleId: target.moduleId,
                        action: UInt32(XNUSU_MOD_ACT_REMOVE.rawValue),
                        label: "移除"
                    )
                }
                removeTarget = nil
            }
        } message: {
            Text("xnusud 将在下次扫描时清理该模块目录及其关联规则。")
        }
    }

    private func moduleRow(_ mod: ModuleDiskItem) -> some View {
        let name = mod.name.isEmpty ? mod.moduleId : mod.name
        let color = mod.removePending ? Color.red : mod.disabled ? .secondary : ManagerStyle.accent
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                SymbolTile(symbol: mod.removePending ? "trash" : "shippingbox.fill", color: color, size: 44)
                VStack(alignment: .leading, spacing: 4) {
                    Text(name).font(.headline)
                    Text(mod.moduleId).font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                if store.status.connected && !mod.removePending {
                    Toggle("启用\(name)", isOn: Binding(
                        get: { !mod.disabled },
                        set: { on in
                            store.queueModuleAction(
                                moduleId: mod.moduleId,
                                action: on ? UInt32(XNUSU_MOD_ACT_ENABLE.rawValue) : UInt32(XNUSU_MOD_ACT_DISABLE.rawValue),
                                label: on ? "启用" : "禁用"
                            )
                        }
                    ))
                    .labelsHidden()
                }
            }
            FlowRow(spacing: 6) {
                Tag(text: mod.removePending ? "待移除" : mod.disabled ? "已禁用" : "已启用", color: color)
                Tag(text: "v\(mod.version) (\(mod.versionCode))", color: .secondary)
                if !mod.author.isEmpty { Tag(text: mod.author, color: .secondary) }
            }
            if !mod.description.isEmpty {
                Text(mod.description)
                    .font(.subheadline)
            }
            let modWarns = store.modHealthWarnings.filter { $0.moduleId == mod.moduleId }
            if !modWarns.isEmpty {
                ForEach(modWarns) { w in
                    Label(w.message, systemImage: w.level == "error" ? "xmark.octagon" : "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(w.level == "error" ? .red : .orange)
                }
            }
            if store.status.connected && !mod.removePending {
                Divider()
                FlowRow(spacing: 10) {
                    if mod.hasAction {
                        Button {
                            actionBusyId = mod.moduleId
                            Task {
                                let res = await store.runModuleAction(moduleId: mod.moduleId)
                                actionBusyId = nil
                                actionTitle = "\(mod.name.isEmpty ? mod.moduleId : mod.name) · Action"
                                actionExitCode = res.exitCode
                                actionOutput = res.output.isEmpty ? "(无输出)" : res.output
                                showActionSheet = true
                            }
                        } label: {
                            if actionBusyId == mod.moduleId {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("执行 Action", systemImage: "play.circle")
                            }
                        }
                        .font(.subheadline)
                        .buttonStyle(.bordered)
                        .disabled(actionBusyId != nil)
                    }
                    if mod.hasWebroot {
                        Button {
                            webTarget = mod
                        } label: {
                            Label("面板", systemImage: "globe")
                        }
                        .font(.subheadline)
                        .buttonStyle(.bordered)
                    }
                    if !mod.updateJson.isEmpty {
                        Button {
                            updateCheckingId = mod.moduleId
                            Task {
                                let res = await store.checkModuleUpdate(mod)
                                updateCheckingId = nil
                                updateResult = res.info
                                updateError = res.error
                                showUpdateAlert = true
                            }
                        } label: {
                            if updateCheckingId == mod.moduleId {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("检查更新", systemImage: "arrow.down.circle")
                            }
                        }
                        .font(.subheadline)
                        .buttonStyle(.bordered)
                        .disabled(updateCheckingId != nil)
                    }
                    Button("标记移除", role: .destructive) {
                        removeTarget = mod
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                }
            }
        }
        .padding(.vertical, 10)
    }
}
