// SPDX-License-Identifier: MIT
import SwiftUI

struct ModulesView: View {
    @ObservedObject var store: XnuSUStore
    @State private var removeTarget: ModuleDiskItem?

    var body: some View {
        List {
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
                } else if store.diskModules.isEmpty {
                    Text("未发现已安装模块。")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(store.diskModules) { mod in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(mod.name.isEmpty ? mod.moduleId : mod.name)
                                            .font(.headline)
                                        Text("v\(mod.version) (\(mod.versionCode))")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Text("\(mod.moduleId) · \(mod.author)")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Text(mod.removePending ? "待移除" : (mod.disabled ? "已禁用" : "已启用"))
                                    .font(.caption.bold())
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background((mod.removePending ? Color.red : (mod.disabled ? Color.orange : Color.green)).opacity(0.16), in: Capsule())
                                if store.status.connected && !mod.removePending {
                                    Toggle("", isOn: Binding(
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
                            if !mod.description.isEmpty {
                                Text(mod.description)
                                    .font(.subheadline)
                            }
                            if store.status.connected && !mod.removePending {
                                HStack {
                                    Spacer()
                                    Button("标记移除", role: .destructive) {
                                        removeTarget = mod
                                    }
                                    .font(.caption)
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }
            } header: {
                HStack {
                    Text("磁盘模块列表（\(store.diskModules.count)）")
                    if store.pendingModActions > 0 {
                        Spacer()
                        Text("待处理队列：\(store.pendingModActions)")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
            }

            Section("内核实时 Tweak 过滤器（\(store.tweaks.count) · gen \(store.tweaksGen)）") {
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

            Section("内核实时 VFS Overlays（\(store.overlays.count) · gen \(store.overlaysGen)）") {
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
        .listStyle(.insetGrouped)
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
}
