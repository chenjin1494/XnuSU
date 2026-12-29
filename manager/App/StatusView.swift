// SPDX-License-Identifier: MIT
import SwiftUI

struct StatusView: View {
    @ObservedObject var store: XnuSUStore
    @State private var showSafeConfirm = false
    @State private var pendingSafeEnable = false
    @State private var showRespringConfirm = false
    @State private var showRebootConfirm = false
    @State private var showDisableAllConfirm = false

    private let columns = [
        GridItem(.flexible(), spacing: 14),
        GridItem(.flexible(), spacing: 14),
        GridItem(.flexible(), spacing: 14),
        GridItem(.flexible(), spacing: 14),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                heroCard

                if store.status.connected {
                    LazyVGrid(columns: columns, spacing: 14) {
                        metricCard("白名单规则", "\(store.status.ruleCount)", "gen \(store.rulesGen)", .blue)
                        metricCard("VFS Overlays", "\(store.status.overlayCount)", "命中 \(store.status.overlayHitCount)", .indigo)
                        metricCard("Tweak 过滤器", "\(store.tweaks.count)", "已注入 \(store.status.injectCount)", .purple)
                        metricCard("活跃会话", "\(store.status.sessionCount)", "授权 \(store.status.grantCount) / 拒绝 \(store.status.denyCount)", .teal)
                    }

                    springBoardCard
                    if store.status.safeModeActive && (store.status.safeModeReason == 3 || store.status.safeModeReason == 4) {
                        safeRecoveryGuideCard
                    }
                    safeModeCard
                    powerActionsCard
                } else {
                    offlineDiagCard
                }

                processIdentityCard
            }
            .padding(20)
        }
        .alert(pendingSafeEnable ? "确认开启安全模式？" : "确认关闭安全模式？", isPresented: $showSafeConfirm) {
            Button("取消", role: .cancel) {}
            Button(pendingSafeEnable ? "开启" : "关闭", role: pendingSafeEnable ? .destructive : nil) {
                store.setSafeMode(enable: pendingSafeEnable)
            }
        } message: {
            Text(pendingSafeEnable
                 ? "开启后内核将立即停止新进程的 Tweak 注入与模块视图。"
                 : "关闭后内核将恢复允许白名单匹配的模块视图与 Tweak 注入。")
        }
        .alert("重启 SpringBoard？", isPresented: $showRespringConfirm) {
            Button("取消", role: .cancel) {}
            Button("立即重启", role: .destructive) { store.requestRespring() }
        } message: {
            Text("将重新加载桌面与 SpringBoard 插件。")
        }
        .alert("重启设备？", isPresented: $showRebootConfirm) {
            Button("取消", role: .cancel) {}
            Button("确认重启", role: .destructive) { store.requestReboot() }
        } message: {
            Text("平板将立即执行整机重启。")
        }
        .alert("禁用全部模块并重启 SpringBoard？", isPresented: $showDisableAllConfirm) {
            Button("取消", role: .cancel) {}
            Button("全部禁用并重启", role: .destructive) { store.disableAllModsAndRespring() }
        } message: {
            Text("将在所有模块目录写入 disable 标记，然后重载 SpringBoard 以排查问题模块。")
        }
    }

    private var heroCard: some View {
        HStack(spacing: 16) {
            Image(systemName: store.status.connected
                  ? (store.status.safeModeActive ? "shield.lefthalf.filled.trianglebadge.exclamationmark" : "checkmark.shield.fill")
                  : "xmark.shield.fill")
                .font(.system(size: 42))
                .foregroundStyle(store.status.connected
                                 ? (store.status.safeModeActive ? .orange : .green)
                                 : .red)

            VStack(alignment: .leading, spacing: 4) {
                Text(store.status.connected
                     ? (store.status.safeModeActive ? "XnuSU 内核已连接 · 安全模式" : "XnuSU 内核已连接")
                     : "内核控制通道未连接")
                    .font(.title2.bold())
                Text(store.status.connected
                     ? "协议 v\(store.status.protoVersion) · org.unixnu.xnusu · \(store.status.safeModeReasonText)"
                     : "\(xnusuErrLabel(store.status.rc, errno: store.status.osErrno)) (probe stage=\(store.status.probeStage))")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                if let ts = store.lastRefresh {
                    Text("最近刷新：\(ts.formatted(date: .omitted, time: .standard))")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
            Spacer()
            Button {
                store.refreshAll()
            } label: {
                Label("刷新", systemImage: "arrow.clockwise")
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .disabled(store.isBusy)
        }
        .padding(18)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private func metricCard(_ title: String, _ value: String, _ footnote: String, _ tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 32, weight: .bold, design: .rounded))
                .foregroundStyle(tint)
            Text(footnote)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var springBoardCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("SpringBoard 注入摘要", systemImage: "rectangle.stack.badge.play")
                .font(.headline)
            if let err = store.diagError {
                Text("无法读取 kern.unixnu_xnusu_diag：\(err)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                let sbExec = store.parseDiagValue("sb_exec") ?? "-"
                let sbAmfi = store.parseDiagValue("sb_amfi") ?? "-"
                let sbAdd = store.parseDiagValue("add") ?? "-"
                let sbAllow = store.parseDiagValue("allow") ?? "-"
                let hdeny = store.parseDiagValue("hdeny") ?? "-"
                let sbHdeny = store.parseDiagValue("sb_hdeny") ?? "-"
                HStack(spacing: 24) {
                    diagKV("sb_exec", sbExec)
                    diagKV("注入写入", sbAdd == "1" ? "已插入" : sbAdd)
                    diagKV("sb_amfi", sbAmfi)
                    diagKV("AMFI 放行", sbAllow == "1" ? "是" : sbAllow)
                    diagKV("隐藏拦截", "\(hdeny) (SB: \(sbHdeny))")
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var powerActionsCard: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Label("生效与电源控制", systemImage: "arrow.clockwise.circle")
                    .font(.headline)
                Text(store.pendingRestart ? "检测到待生效的模块更改，建议重启 SpringBoard。" : "更改模块或插件后可在此快速重载。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("重启 SpringBoard") { showRespringConfirm = true }
                .buttonStyle(.borderedProminent)
            Button("重启设备", role: .destructive) { showRebootConfirm = true }
                .buttonStyle(.bordered)
        }
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var safeRecoveryGuideCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("安全模式自动恢复指引", systemImage: "lifepreserver.fill")
                .font(.headline)
                .foregroundStyle(.orange)
            Text(store.status.safeModeReason == 3
                 ? "检测到连续启动未完成（boot-loop 自动保护）。建议先禁用全部模块，重启 SpringBoard 后再逐个排查启用。"
                 : "检测到配置文件校验异常。请先禁用全部模块或导出诊断包检查 allowlist/state 文件。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            HStack {
                Button("全部禁用并重启 SpringBoard", role: .destructive) {
                    showDisableAllConfirm = true
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 14))
    }

    private var safeModeCard: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Label("安全模式控制", systemImage: "exclamationmark.shield")
                    .font(.headline)
                Text("当前状态：\(store.status.safeModeActive ? "已开启" : "已关闭") · 启动计数 \(store.status.bootAttempts)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(store.status.safeModeActive ? "关闭安全模式" : "开启安全模式",
                   role: store.status.safeModeActive ? nil : .destructive) {
                pendingSafeEnable = !store.status.safeModeActive
                showSafeConfirm = true
            }
            .buttonStyle(.bordered)
        }
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var offlineDiagCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("连接排查信息", systemImage: "exclamationmark.triangle.fill")
                .font(.headline)
                .foregroundStyle(.orange)
            Text("管理器以普通沙盒进程运行，不申请 root 或 no-sandbox entitlement，仅依赖内核 allowlist 中的 manager (0x40) 能力访问 org.unixnu.xnusu。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Text("probe_stage: 1=socket(), 2=ioctl(CTLIOCGINFO), 3=connect()；当前 stage=\(store.status.probeStage), errno=\(store.status.osErrno)")
                .font(.caption.monospaced())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var processIdentityCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("当前管理器进程身份", systemImage: "person.badge.key")
                .font(.headline)
            Text("PID=\(store.selfPid)  UID=\(store.selfUid)  GID=\(store.selfGid)")
                .font(.subheadline.monospaced())
            Text(store.selfExec)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private func diagKV(_ key: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(key)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.bold().monospaced())
        }
    }
}
