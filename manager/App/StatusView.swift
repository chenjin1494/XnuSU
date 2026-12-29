// SPDX-License-Identifier: MIT
import SwiftUI

struct StatusView: View {
    @ObservedObject var store: XnuSUStore
    @State private var showSafeConfirm = false
    @State private var pendingSafeEnable = false
    @State private var showRespringConfirm = false
    @State private var showRebootConfirm = false
    @State private var showDisableAllConfirm = false

    @ScaledMetric(relativeTo: .body) private var metricWidth: CGFloat = 172

    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                dashboard(width: geometry.size.width)
            }
            .background(ManagerStyle.canvas)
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

    private func dashboard(width: CGFloat) -> some View {
        let inset: CGFloat = width < 600 ? 14 : 24
        let available = min(width - inset * 2, ManagerStyle.maxWidth)
        let wide = available >= 4 * metricWidth + 42
        let count = wide ? 4 : (available >= 2 * metricWidth - 54 ? 2 : 1)
        let layout = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 14))
                          : AnyLayout(VStackLayout(spacing: 14))
        return VStack(alignment: .leading, spacing: 16) {
            heroCard(compact: !wide)
            if store.status.connected {
                if store.status.safeModeActive && [3, 4].contains(store.status.safeModeReason) {
                    safeRecoveryGuideCard
                }
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 14), count: count), spacing: 14) {
                    metric("白名单规则", "\(store.status.ruleCount)", "版本 \(store.rulesGen)", "checkmark.shield.fill", ManagerStyle.accent)
                    metric("VFS 覆盖", "\(store.status.overlayCount)", "命中 \(store.status.overlayHitCount)", "square.3.layers.3d", .blue)
                    metric("Tweak 过滤器", "\(store.tweaks.count)", "已注入 \(store.status.injectCount)", "line.3.horizontal.decrease", .indigo)
                    metric("活跃会话", "\(store.status.sessionCount)", "授权 \(store.status.grantCount) · 拒绝 \(store.status.denyCount)", "person.2.fill", .cyan)
                }
                layout {
                    safeModeCard
                    powerActionsCard
                }
                springBoardCard(wide: wide)
            } else if store.lastRefresh != nil {
                offlineDiagCard
            }
            if store.lastRefresh != nil { processIdentityCard }
        }
        .frame(maxWidth: ManagerStyle.maxWidth)
        .padding(inset)
        .frame(maxWidth: .infinity)
    }

    private func heroCard(compact: Bool) -> some View {
        let status = store.status
        let waiting = store.lastRefresh == nil
        let title = waiting ? "正在连接内核" : !status.connected ? "内核未连接"
            : status.safeModeActive ? "安全模式已开启" : "内核已连接"
        let light: Color = waiting ? .white : !status.connected ? Color(red: 1, green: 0.58, blue: 0.55)
            : status.safeModeActive ? .yellow : ManagerStyle.mint
        return VStack(alignment: .leading, spacing: 22) {
            HStack(spacing: 15) {
                ManagerMark()
                VStack(alignment: .leading, spacing: 5) {
                    Text("XnuSU Manager")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(ManagerStyle.mint)
                    Text(title).font(.title.bold())
                }
            }
            if waiting {
                ProgressView().tint(.white)
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 9) {
                    Image(systemName: status.connected && !status.safeModeActive ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                        .foregroundStyle(light)
                    Text(status.connected
                         ? "\(status.safeModeReasonText)  ·  协议 v\(status.protoVersion)  ·  org.unixnu.xnusu"
                         : xnusuErrLabel(status.rc, errno: status.osErrno))
                        .font(.subheadline.weight(.medium))
                }
                if let ts = store.lastRefresh {
                    Text("更新于 \(ts.formatted(date: .omitted, time: .standard))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
        }
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(24)
        .background {
            LinearGradient(colors: [ManagerStyle.navy, Color(red: 0.02, green: 0.25, blue: 0.32)],
                           startPoint: .leading, endPoint: .trailing)
                .overlay { RibbonLines().opacity(compact ? 0.35 : 1) }
        }
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
    }

    private func metric(_ title: String, _ value: String, _ detail: String, _ symbol: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                SymbolTile(symbol: symbol, color: color, size: 30)
                Text(title).font(.subheadline.weight(.medium))
            }
            Text(value).font(.system(.largeTitle, design: .rounded, weight: .bold))
            Text(detail).font(.caption).foregroundStyle(.secondary)
        }
        .monospacedDigit()
        .managerCard(inset: 14)
        .accessibilityElement(children: .combine)
    }

    private var safeModeCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            PanelTitle(title: "安全模式", symbol: "shield.lefthalf.filled", color: .orange)
            Text("\(store.status.safeModeActive ? "已开启" : "已关闭") · 启动计数 \(store.status.bootAttempts)")
                .font(.subheadline).foregroundStyle(.secondary)
            Button(store.status.safeModeActive ? "关闭安全模式" : "开启安全模式",
                   role: store.status.safeModeActive ? nil : .destructive) {
                pendingSafeEnable = !store.status.safeModeActive
                showSafeConfirm = true
            }
            .buttonStyle(.bordered)
            .tint(store.status.safeModeActive ? ManagerStyle.accent : .orange)
        }
        .managerCard()
    }

    private var powerActionsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            PanelTitle(title: "重载与重启", symbol: "arrow.clockwise", color: .blue)
            Text(store.pendingRestart ? "模块更改待生效，请重启 SpringBoard。" : "重启 SpringBoard 可应用模块更改。")
                .font(.subheadline).foregroundStyle(store.pendingRestart ? Color.orange : .secondary)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) {
                    powerActionButtons
                }
                VStack(alignment: .leading, spacing: 10) {
                    powerActionButtons
                }
            }
        }
        .managerCard()
    }

    @ViewBuilder
    private var powerActionButtons: some View {
        Button {
            showRespringConfirm = true
        } label: {
            Text("重启 SpringBoard").fixedSize()
        }
        .buttonStyle(.borderedProminent)
        Button(role: .destructive) {
            showRebootConfirm = true
        } label: {
            Text("重启设备").fixedSize()
        }
        .buttonStyle(.bordered)
        .tint(.red)
    }

    private var safeRecoveryGuideCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            PanelTitle(title: "安全模式恢复指南", symbol: "lifepreserver.fill", color: .orange)
            Text(store.status.safeModeReason == 3
                 ? "连续启动未完成。建议先禁用全部模块，重启 SpringBoard 后再逐个启用排查。"
                 : "配置文件校验异常。请先禁用全部模块或导出诊断包检查 allowlist 和 state 文件。")
                .font(.subheadline)
            Button("全部禁用并重启 SpringBoard", role: .destructive) { showDisableAllConfirm = true }
                .buttonStyle(.bordered)
                .tint(.red)
        }
        .managerCard()
    }

    private func springBoardCard(wide: Bool) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            PanelTitle(title: "SpringBoard 注入摘要", symbol: "rectangle.stack", color: .indigo)
            if let err = store.diagError {
                Text("无法读取 kern.unixnu_xnusu_diag：\(err)")
                    .font(.subheadline).foregroundStyle(.secondary)
            } else {
                let add = store.parseDiagValue("add") ?? "-"
                let allow = store.parseDiagValue("allow") ?? "-"
                let columns = wide ? Array(repeating: GridItem(.flexible(), alignment: .leading), count: 5)
                                   : [GridItem(.adaptive(minimum: 116), alignment: .leading)]
                LazyVGrid(columns: columns, alignment: .leading, spacing: 16) {
                    diagKV("sb_exec", store.parseDiagValue("sb_exec") ?? "-")
                    diagKV("注入写入", add == "1" ? "已插入" : add)
                    diagKV("sb_amfi", store.parseDiagValue("sb_amfi") ?? "-")
                    diagKV("AMFI 放行", allow == "1" ? "是" : allow)
                    diagKV("隐藏拦截", "\(store.parseDiagValue("hdeny") ?? "-") (SB: \(store.parseDiagValue("sb_hdeny") ?? "-"))")
                }
            }
        }
        .managerCard()
    }

    private func diagKV(_ key: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(key).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.subheadline.bold().monospaced())
        }
    }

    private var offlineDiagCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            PanelTitle(title: "连接排查", symbol: "exclamationmark.triangle.fill", color: .orange)
            Text("管理器在普通沙盒内运行。请确认内核白名单已为当前管理器授予 manager (0x40) 权限。")
                .font(.subheadline)
            Text("stage=\(store.status.probeStage)  errno=\(store.status.osErrno)\n1 socket()  ·  2 ioctl(CTLIOCGINFO)  ·  3 connect()")
                .font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
        }
        .managerCard()
    }

    private var processIdentityCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            PanelTitle(title: "管理器进程", symbol: "person.badge.key")
            Text("PID \(store.selfPid)   UID \(store.selfUid)   GID \(store.selfGid)")
                .font(.subheadline.monospaced())
            Text(store.selfExec)
                .font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
        }
        .managerCard()
    }
}

// Two crossing families of curves echo the folded X on the app icon.
private struct RibbonLines: View {
    var body: some View {
        Canvas { context, size in
            let w = size.width, h = size.height
            for i in 0...32 {
                let t = CGFloat(i) / 32
                var line = Path()
                line.move(to: CGPoint(x: w * 0.28, y: h * (1.3 - t * 0.5)))
                line.addCurve(to: CGPoint(x: w * 1.04, y: h * (0.56 - t)),
                              control1: CGPoint(x: w * 0.60, y: -h * t * 0.6),
                              control2: CGPoint(x: w * 0.77, y: h * (1.6 - t * 0.25)))
                context.stroke(line, with: .color(ManagerStyle.mint.opacity(0.55)), lineWidth: 0.9)
                var cross = Path()
                cross.move(to: CGPoint(x: w * 0.46, y: -h * t))
                cross.addCurve(to: CGPoint(x: w, y: h * (0.5 + t * 0.68)),
                               control1: CGPoint(x: w * 0.68, y: h * (1.2 + t * 0.55)),
                               control2: CGPoint(x: w * 0.86, y: -h * t * 0.36))
                context.stroke(cross, with: .color(.cyan.opacity(0.55)), lineWidth: 0.85)
            }
        }
        .mask(LinearGradient(colors: [.clear, .clear, .white], startPoint: .leading, endPoint: .trailing))
        .accessibilityHidden(true)
    }
}
