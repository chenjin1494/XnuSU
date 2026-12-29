// SPDX-License-Identifier: MIT
// Data models and background-refreshing single-socket store for XnuSU Manager.
import Foundation
import SwiftUI

enum XnuSUProfile {
    static let root: UInt32        = 1 << 0
    static let moduleView: UInt32  = 1 << 1
    static let tweakInject: UInt32 = 1 << 2
    static let fullFS: UInt32      = 1 << 3
    static let noSandbox: UInt32   = 1 << 4
    static let platformBin: UInt32 = 1 << 5
    static let manager: UInt32     = 1 << 6

    struct FlagItem: Identifiable {
        let id: UInt32
        let bit: UInt32
        let shortName: String
        let title: String
        let detail: String
        let reserved: Bool
    }

    static let allFlags: [FlagItem] = [
        .init(id: root, bit: root, shortName: "root", title: "Root 提权", detail: "允许按需切换 uid/gid=0", reserved: false),
        .init(id: moduleView, bit: moduleView, shortName: "module", title: "模块视图", detail: "启用进程级虚拟 Overlay 视图", reserved: false),
        .init(id: tweakInject, bit: tweakInject, shortName: "tweak", title: "Tweak 注入", detail: "允许匹配 filter 的模块注入", reserved: false),
        .init(id: fullFS, bit: fullFS, shortName: "full-fs", title: "文件系统放宽", detail: "显式放宽沙盒文件访问", reserved: false),
        .init(id: noSandbox, bit: noSandbox, shortName: "no-sandbox", title: "沙盒豁免", detail: "显式跳过 MACF 沙盒限制", reserved: false),
        .init(id: platformBin, bit: platformBin, shortName: "platform", title: "平台标识（预留未启用）", detail: "当前内核未消费此标志位", reserved: true),
        .init(id: manager, bit: manager, shortName: "manager", title: "管理器权限", detail: "允许调用管理级 kctl 指令", reserved: false),
    ]

    static func badges(for mask: UInt32) -> [String] {
        allFlags.filter { (mask & $0.bit) != 0 }.map(\.shortName)
    }
}

struct AllowRuleItem: Identifiable, Hashable {
    var id: UInt32 { ruleId }
    let ruleId: UInt32
    let enabled: Bool
    let matchMode: UInt8
    let profile: UInt32
    let cdhashHex: String
    let execPath: String
    let signingId: String
    let teamId: String
    let note: String

    var modeLabel: String {
        switch matchMode {
        case 0: return "CDHash"
        case 1: return "Signing ID"
        case 2: return "Team ID"
        default: return "未知(\(matchMode))"
        }
    }
}

struct OverlayItem: Identifiable, Hashable {
    let id = UUID()
    let moduleId: String
    let virtualPath: String
    let realPath: String
    let isDir: Bool
    let isWhiteout: Bool
    let scope: UInt32
    let priority: Int32
    let enabled: Bool

    var scopeLabel: String {
        switch scope {
        case 0: return "仅匹配规则"
        case 1: return "已授权进程"
        case 2: return "系统进程"
        default: return "未知(\(scope))"
        }
    }
}

struct TweakFilterItem: Identifiable, Hashable {
    let id = UUID()
    let moduleId: String
    let enabled: Bool
    let requireAll: Bool
    let hasClasses: Bool
    let bundles: [String]
    let execs: [String]
}

enum XnuSUModFlag {
    static let customize: UInt32 = 1 << 8
    static let uninstall: UInt32 = 1 << 9
    static let action: UInt32    = 1 << 10
    static let webroot: UInt32   = 1 << 11
}

struct RuleTemplate: Identifiable, Codable, Hashable {
    let id: String
    let name: String
    let profile: UInt32
    var isBuiltin: Bool = false

    static let builtins: [RuleTemplate] = [
        .init(id: "builtin-tweak", name: "仅 Tweak 集成", profile: XnuSUProfile.tweakInject, isBuiltin: true),
        .init(id: "builtin-root", name: "标准 Root", profile: XnuSUProfile.root | XnuSUProfile.moduleView, isBuiltin: true),
        .init(id: "builtin-dev", name: "全功能开发", profile: XnuSUProfile.root | XnuSUProfile.moduleView | XnuSUProfile.tweakInject | XnuSUProfile.fullFS | XnuSUProfile.noSandbox, isBuiltin: true),
        .init(id: "builtin-mgr", name: "管理器", profile: XnuSUProfile.manager, isBuiltin: true),
    ]
}

struct ModHealthWarning: Identifiable, Hashable {
    let id = UUID()
    let moduleId: String
    let level: String
    let message: String
}

struct AppEntry: Identifiable, Hashable {
    var id: String { execPath }
    let name: String
    let bundleId: String
    let execPath: String
    let realPath: String
    let cdhash: String
    let signingId: String
    let teamId: String
    let isSystem: Bool
    let readable: Bool
}

struct ModuleUpdateInfo: Identifiable {
    let id: String
    let version: String
    let versionCode: UInt32
    let zipUrl: String
    let changelog: String
    let hasUpdate: Bool
}

struct ModuleDiskItem: Identifiable, Hashable {
    var id: String { moduleId }
    let moduleId: String
    let name: String
    let version: String
    let versionCode: UInt32
    let author: String
    let description: String
    let updateJson: String
    let flags: UInt32
    let disabled: Bool
    let removePending: Bool

    var hasCustomize: Bool { (flags & XnuSUModFlag.customize) != 0 }
    var hasUninstall: Bool { (flags & XnuSUModFlag.uninstall) != 0 }
    var hasAction: Bool { (flags & XnuSUModFlag.action) != 0 }
    var hasWebroot: Bool { (flags & XnuSUModFlag.webroot) != 0 }
}

struct KernelStatusSnapshot {
    var connected = false
    var rc: Int32 = -1
    var osErrno: Int32 = 0
    var probeStage: Int32 = 0
    var protoVersion: UInt32 = 0
    var enabled: UInt32 = 0
    var safeModeActive = false
    var safeModeReason: UInt32 = 0
    var bootAttempts: UInt32 = 0
    var ruleCount: UInt32 = 0
    var overlayCount: UInt32 = 0
    var sessionCount: UInt32 = 0
    var grantCount: UInt64 = 0
    var denyCount: UInt64 = 0
    var injectCount: UInt64 = 0
    var overlayHitCount: UInt64 = 0

    var safeModeReasonText: String {
        switch safeModeReason {
        case 0: return "正常模式"
        case 1: return "手动开启 (.safe_mode)"
        case 2: return "启动参数 (xnusu-safe=1)"
        case 3: return "连续启动失败自动保护"
        case 4: return "配置文件校验异常"
        default: return "原因 \(safeModeReason)"
        }
    }
}

private func cString<T>(_ value: T) -> String {
    withUnsafePointer(to: value) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout<T>.size) { cstr in
            String(cString: cstr)
        }
    }
}

private func copyString<T>(_ string: String, into field: inout T) {
    withUnsafeMutablePointer(to: &field) { ptr in
        let cap = MemoryLayout<T>.size
        ptr.withMemoryRebound(to: CChar.self, capacity: cap) { dst in
            dst.initialize(repeating: 0, count: cap)
            string.withCString { src in
                let len = min(strlen(src), cap - 1)
                memcpy(dst, src, len)
            }
        }
    }
}

func xnusuErrLabel(_ rc: Int32, errno osErrno: Int32 = 0) -> String {
    let base: String
    switch rc {
    case 0:  base = "正常"
    case 1:  base = "权限不足或拒绝 (DENIED)"
    case 2:  base = "参数无效 (INVALID)"
    case 3:  base = "协议版本不匹配 (BAD_VERSION)"
    case 4:  base = "未找到 (NOT_FOUND)"
    case 5:  base = "表或队列已满 (FULL)"
    case 6:  base = "安全模式限制 (SAFE_MODE)"
    case 7:  base = "会话已失效 (STALE_SESSION)"
    case 8:  base = "内核控制通道不可用 (DISABLED)"
    case 9:  base = "I/O 错误 (IO)"
    case 10: base = "内部错误 (INTERNAL)"
    default: base = "错误 \(rc)"
    }
    if osErrno != 0 {
        let msg = String(cString: strerror(osErrno))
        return "\(base) [errno=\(osErrno): \(msg)]"
    }
    return base
}

private struct DecodedSnapshot {
    let status: KernelStatusSnapshot
    let rules: [AllowRuleItem]
    let rulesGen: UInt32
    let allowError: String?
    let overlays: [OverlayItem]
    let overlaysGen: UInt32
    let overlaysError: String?
    let tweaks: [TweakFilterItem]
    let tweaksGen: UInt32
    let tweaksError: String?
    let diskModules: [ModuleDiskItem]
    let diskModulesError: String?
    let diagString: String
    let diagError: String?
    let kernelLogText: String
    let kernelLogError: String?
    let bootArgs: String
    let bootArgsError: String?
    let fileLogText: String
    let fileLogError: String?
    let selfExec: String
    let selfUid: UInt32
    let selfGid: UInt32
    let selfPid: UInt32
    let pendingModActions: UInt32
}

private func fetchSnapshotBackground() -> DecodedSnapshot {
    let ptr = UnsafeMutablePointer<xnusu_mgr_snapshot_t>.allocate(capacity: 1)
    ptr.initialize(to: xnusu_mgr_snapshot_t())
    var klogBuf = [CChar](repeating: 0, count: Int(XNUSU_LOG_RING_BYTES) + 1)
    var flogBuf = [CChar](repeating: 0, count: 8192)
    defer {
        ptr.deinitialize(count: 1)
        ptr.deallocate()
    }
    klogBuf.withUnsafeMutableBufferPointer { kp in
        flogBuf.withUnsafeMutableBufferPointer { fp in
            ptr.pointee.klog_text = kp.baseAddress
            ptr.pointee.klog_cap = kp.count
            ptr.pointee.filelog_text = fp.baseAddress
            ptr.pointee.filelog_cap = fp.count
            xnusu_mgr_fetch_all(ptr)
        }
    }
    let raw = ptr.pointee

    var snap = KernelStatusSnapshot()
    snap.rc = raw.status.rc
    snap.osErrno = raw.status.os_errno
    snap.probeStage = raw.status.open_stage
    if raw.status.rc == 0 {
        snap.connected = true
        snap.protoVersion = raw.status.proto_version
        snap.enabled = raw.status.enabled
        snap.safeModeActive = raw.status.safe_mode_active != 0
        snap.safeModeReason = raw.status.safe_mode_reason
        snap.bootAttempts = raw.status.boot_attempts
        snap.ruleCount = raw.status.rule_count
        snap.overlayCount = raw.status.overlay_count
        snap.sessionCount = raw.status.session_count
        snap.grantCount = raw.status.grant_count
        snap.denyCount = raw.status.deny_count
        snap.injectCount = raw.status.inject_count
        snap.overlayHitCount = raw.status.overlay_hit_count
    }

    var rules: [AllowRuleItem] = []
    if raw.allow_rc == 0 {
        withUnsafePointer(to: raw.rules) { base in
            base.withMemoryRebound(to: xnusu_mgr_rule_t.self, capacity: Int(XNUSU_MAX_RULES)) { arr in
                for i in 0..<Int(raw.rules_count) {
                    let r = arr[i]
                    rules.append(AllowRuleItem(
                        ruleId: r.rule_id,
                        enabled: r.enabled != 0,
                        matchMode: r.match_mode,
                        profile: r.profile,
                        cdhashHex: cString(r.cdhash_hex),
                        execPath: cString(r.exec_path),
                        signingId: cString(r.signing_id),
                        teamId: cString(r.team_id),
                        note: cString(r.note)
                    ))
                }
            }
        }
    }

    var overlays: [OverlayItem] = []
    if raw.overlay_rc == 0 {
        withUnsafePointer(to: raw.overlays) { base in
            base.withMemoryRebound(to: xnusu_mgr_overlay_t.self, capacity: Int(XNUSU_MAX_OVERLAYS)) { arr in
                for i in 0..<Int(raw.overlays_count) {
                    let o = arr[i]
                    overlays.append(OverlayItem(
                        moduleId: cString(o.module_id),
                        virtualPath: cString(o.virtual_path),
                        realPath: cString(o.real_path),
                        isDir: o.is_dir != 0,
                        isWhiteout: o.is_whiteout != 0,
                        scope: o.scope,
                        priority: o.priority,
                        enabled: o.enabled != 0
                    ))
                }
            }
        }
    }

    var tweaks: [TweakFilterItem] = []
    if raw.tweak_rc == 0 {
        let maxF = Int(XNUSU_MAX_K_FILTER)
        let stride = Int(XNUSU_K_FILTER_STR)
        withUnsafePointer(to: raw.tweaks) { base in
            base.withMemoryRebound(to: xnusu_mgr_tweak_t.self, capacity: Int(XNUSU_MAX_TWEAK_RULES)) { arr in
                for i in 0..<Int(raw.tweaks_count) {
                    let t = arr[i]
                    let bc = min(Int(t.bundle_count), maxF)
                    let ec = min(Int(t.exec_count), maxF)
                    var bs: [String] = []
                    withUnsafePointer(to: t.bundles) { bp in
                        bp.withMemoryRebound(to: CChar.self, capacity: maxF * stride) { cp in
                            for j in 0..<bc { bs.append(String(cString: cp.advanced(by: j * stride))) }
                        }
                    }
                    var es: [String] = []
                    withUnsafePointer(to: t.execs) { ep in
                        ep.withMemoryRebound(to: CChar.self, capacity: maxF * stride) { cp in
                            for j in 0..<ec { es.append(String(cString: cp.advanced(by: j * stride))) }
                        }
                    }
                    tweaks.append(TweakFilterItem(
                        moduleId: cString(t.module_id),
                        enabled: t.enabled != 0,
                        requireAll: t.require_all != 0,
                        hasClasses: t.has_classes != 0,
                        bundles: bs,
                        execs: es
                    ))
                }
            }
        }
    }

    var mods: [ModuleDiskItem] = []
    if raw.mods_rc == 0 {
        withUnsafePointer(to: raw.mods) { base in
            base.withMemoryRebound(to: xnusu_mgr_module_t.self, capacity: Int(XNUSU_MAX_MODULES)) { arr in
                for i in 0..<Int(raw.mods_count) {
                    let m = arr[i]
                    mods.append(ModuleDiskItem(
                        moduleId: cString(m.id),
                        name: cString(m.name),
                        version: cString(m.version),
                        versionCode: m.version_code,
                        author: cString(m.author),
                        description: cString(m.description),
                        updateJson: cString(m.update_json),
                        flags: m.flags,
                        disabled: m.disabled != 0,
                        removePending: m.remove_pending != 0
                    ))
                }
            }
        }
    }

    let bootArgs = raw.bootargs_rc == 0 ? cString(raw.bootargs_text) : ""
    let bootErr: String? = (raw.bootargs_rc == 0 && !bootArgs.isEmpty) ? nil :
        (raw.bootargs_rc == 0 ? "已被 hide-bootargs=1 隐藏（预期安全行为）" : xnusuErrLabel(raw.bootargs_rc, errno: raw.bootargs_errno))

    return DecodedSnapshot(
        status: snap,
        rules: rules,
        rulesGen: raw.rules_gen,
        allowError: raw.allow_rc == 0 ? nil : xnusuErrLabel(raw.allow_rc),
        overlays: overlays,
        overlaysGen: raw.overlays_gen,
        overlaysError: raw.overlay_rc == 0 ? nil : xnusuErrLabel(raw.overlay_rc),
        tweaks: tweaks,
        tweaksGen: raw.tweaks_gen,
        tweaksError: raw.tweak_rc == 0 ? nil : xnusuErrLabel(raw.tweak_rc),
        diskModules: mods,
        diskModulesError: raw.mods_rc == 0 ? nil : xnusuErrLabel(raw.mods_rc, errno: raw.mods_errno),
        diagString: raw.diag_rc == 0 ? cString(raw.diag_text) : "",
        diagError: raw.diag_rc == 0 ? nil : xnusuErrLabel(raw.diag_rc),
        kernelLogText: raw.klog_rc == 0 ? String(cString: klogBuf) : "",
        kernelLogError: raw.klog_rc == 0 ? nil : xnusuErrLabel(raw.klog_rc),
        bootArgs: bootArgs,
        bootArgsError: bootErr,
        fileLogText: raw.filelog_rc == 0 ? String(cString: flogBuf) : "",
        fileLogError: raw.filelog_rc == 0 ? nil : xnusuErrLabel(raw.filelog_rc, errno: raw.filelog_errno),
        selfExec: cString(raw.self_exec),
        selfUid: raw.self_uid,
        selfGid: raw.self_gid,
        selfPid: raw.self_pid,
        pendingModActions: raw.pending_mod_actions
    )
}

@MainActor
final class XnuSUStore: ObservableObject {
    @Published var status = KernelStatusSnapshot()
    @Published var rules: [AllowRuleItem] = []
    @Published var rulesGen: UInt32 = 0
    @Published var allowError: String?
    @Published var overlays: [OverlayItem] = []
    @Published var overlaysGen: UInt32 = 0
    @Published var overlaysError: String?
    @Published var tweaks: [TweakFilterItem] = []
    @Published var tweaksGen: UInt32 = 0
    @Published var tweaksError: String?
    @Published var diskModules: [ModuleDiskItem] = []
    @Published var diskModulesError: String?
    @Published var diagString = ""
    @Published var diagError: String?
    @Published var kernelLogText = ""
    @Published var kernelLogError: String?
    @Published var bootArgs = ""
    @Published var bootArgsError: String?
    @Published var logText = ""
    @Published var logError: String?
    @Published var selfExec = ""
    @Published var selfUid: UInt32 = 0
    @Published var selfGid: UInt32 = 0
    @Published var selfPid: UInt32 = 0
    @Published var pendingModActions: UInt32 = 0
    @Published var pendingRestart = false
    @Published var installInProgress = false
    @Published var modHealthWarnings: [ModHealthWarning] = []
    @Published var customTemplates: [RuleTemplate] = []
    @Published var bannerMessage: String?
    @Published var bannerIsError = false
    @Published var lastRefresh: Date?
    @Published var isBusy = false

    nonisolated private static func callRpcRaw(
        op: UInt32,
        meta: String? = nil,
        reqData: Data? = nil,
        timeoutMs: Int32 = 25000
    ) -> (rc: Int32, errCode: Int32, exitCode: Int32, osErr: Int32, data: Data?) {
        var outBuf = [CChar](repeating: 0, count: Int(XNUSU_RPC_INLINE_MAX))
        var dnTid: UInt32 = 0
        var exitCode: Int32 = 0
        var errCode: Int32 = 0
        var osErr: Int32 = 0
        let rc: Int32 = {
            if let reqData, !reqData.isEmpty {
                return reqData.withUnsafeBytes { raw in
                    let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    if let meta {
                        return meta.withCString { mc in
                            xnusu_mgr_rpc_exec(op, mc, ptr, reqData.count, timeoutMs,
                                               &outBuf, outBuf.count, &dnTid, &exitCode, &errCode, &osErr)
                        }
                    }
                    return xnusu_mgr_rpc_exec(op, nil, ptr, reqData.count, timeoutMs,
                                              &outBuf, outBuf.count, &dnTid, &exitCode, &errCode, &osErr)
                }
            }
            if let meta {
                return meta.withCString { mc in
                    xnusu_mgr_rpc_exec(op, mc, nil, 0, timeoutMs,
                                       &outBuf, outBuf.count, &dnTid, &exitCode, &errCode, &osErr)
                }
            }
            return xnusu_mgr_rpc_exec(op, nil, nil, 0, timeoutMs,
                                      &outBuf, outBuf.count, &dnTid, &exitCode, &errCode, &osErr)
        }()
        if rc != 0 {
            return (rc, errCode, exitCode, osErr, nil)
        }
        if dnTid != 0 {
            var bptr: UnsafeMutablePointer<UInt8>?
            var blen: Int = 0
            var berr: Int32 = 0
            let drc = xnusu_mgr_blob_download(dnTid, &bptr, &blen, &berr)
            if drc == 0, let p = bptr, blen > 0 {
                let d = Data(bytes: p, count: blen)
                xnusu_mgr_free_buf(p)
                return (0, errCode, exitCode, 0, d)
            }
            if let p = bptr { xnusu_mgr_free_buf(p) }
            return (drc, errCode, exitCode, berr, nil)
        }
        let text = String(cString: outBuf)
        return (0, errCode, exitCode, osErr, text.data(using: .utf8))
    }

    func refreshAll() {
        guard !isBusy else { return }
        isBusy = true
        Task {
            let decoded = await Task.detached(priority: .userInitiated) {
                fetchSnapshotBackground()
            }.value
            self.status = decoded.status
            self.rules = decoded.rules
            self.rulesGen = decoded.rulesGen
            self.allowError = decoded.allowError
            self.overlays = decoded.overlays
            self.overlaysGen = decoded.overlaysGen
            self.overlaysError = decoded.overlaysError
            self.tweaks = decoded.tweaks
            self.tweaksGen = decoded.tweaksGen
            self.tweaksError = decoded.tweaksError
            self.diskModules = decoded.diskModules
            self.diskModulesError = decoded.diskModulesError
            self.diagString = decoded.diagString
            self.diagError = decoded.diagError
            self.kernelLogText = decoded.kernelLogText
            self.kernelLogError = decoded.kernelLogError
            self.bootArgs = decoded.bootArgs
            self.bootArgsError = decoded.bootArgsError
            self.logText = decoded.fileLogText
            self.logError = decoded.fileLogError
            self.selfExec = decoded.selfExec
            self.selfUid = decoded.selfUid
            self.selfGid = decoded.selfGid
            self.selfPid = decoded.selfPid
            self.pendingModActions = decoded.pendingModActions
            self.lastRefresh = Date()
            self.isBusy = false
        }
    }

    func setSafeMode(enable: Bool) {
        var err: Int32 = 0
        let rc = xnusu_mgr_set_safe_mode(enable ? 1 : 0, enable ? 1 : 0, &err)
        if rc == 0 {
            showBanner(enable ? "已开启安全模式，xnusud 将自动持久化 .safe_mode" : "已关闭安全模式，xnusud 将自动清除 .safe_mode", isError: false)
        } else {
            showBanner("切换安全模式失败：\(xnusuErrLabel(rc, errno: err))", isError: true)
        }
        refreshAll()
    }

    func upsertRule(_ item: AllowRuleItem) -> String? {
        var native = xnusu_mgr_rule_t()
        native.rule_id = item.ruleId
        native.enabled = item.enabled ? 1 : 0
        native.match_mode = item.matchMode
        native.profile = item.profile
        copyString(item.cdhashHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), into: &native.cdhash_hex)
        copyString(item.execPath.trimmingCharacters(in: .whitespacesAndNewlines), into: &native.exec_path)
        copyString(item.signingId.trimmingCharacters(in: .whitespacesAndNewlines), into: &native.signing_id)
        copyString(item.teamId.trimmingCharacters(in: .whitespacesAndNewlines), into: &native.team_id)
        copyString(item.note.trimmingCharacters(in: .whitespacesAndNewlines), into: &native.note)

        var err: Int32 = 0
        let rc = xnusu_mgr_upsert_rule(&native, &err)
        if rc == 0 {
            showBanner("规则 #\(item.ruleId) 已同步至内核并等待自动落盘", isError: false)
            refreshAll()
            return nil
        }
        let msg = "保存规则失败：\(xnusuErrLabel(rc, errno: err))"
        showBanner(msg, isError: true)
        return msg
    }

    func deleteRule(id: UInt32) {
        var err: Int32 = 0
        let rc = xnusu_mgr_delete_rule(id, &err)
        if rc == 0 {
            showBanner("已移除规则 #\(id) 并等待自动落盘", isError: false)
        } else {
            showBanner("删除规则失败：\(xnusuErrLabel(rc, errno: err))", isError: true)
        }
        refreshAll()
    }

    func toggleRule(_ item: AllowRuleItem) {
        let updated = AllowRuleItem(
            ruleId: item.ruleId,
            enabled: !item.enabled,
            matchMode: item.matchMode,
            profile: item.profile,
            cdhashHex: item.cdhashHex,
            execPath: item.execPath,
            signingId: item.signingId,
            teamId: item.teamId,
            note: item.note
        )
        _ = upsertRule(updated)
    }

    func queueModuleAction(moduleId: String, action: UInt32, label: String) {
        var err: Int32 = 0
        let rc = moduleId.withCString { cstr in
            xnusu_mgr_queue_mod_action(cstr, action, &err)
        }
        if rc == 0 {
            pendingRestart = true
            showBanner("已提交模块 \(moduleId) 操作（\(label)），xnusud 将于数秒内执行；重启 SpringBoard 后生效", isError: false)
        } else {
            showBanner("提交模块操作失败：\(xnusuErrLabel(rc, errno: err))", isError: true)
        }
        refreshAll()
    }

    func installModuleZip(from url: URL) {
        installInProgress = true
        let scoped = url.startAccessingSecurityScopedResource()
        Task.detached(priority: .userInitiated) {
            defer {
                if scoped { url.stopAccessingSecurityScopedResource() }
            }
            let data: Data
            do {
                data = try Data(contentsOf: url)
            } catch {
                await MainActor.run {
                    self.installInProgress = false
                    self.showBanner("读取安装包失败：\(error.localizedDescription)", isError: true)
                }
                return
            }
            var outBuf = [CChar](repeating: 0, count: 4096)
            var osErr: Int32 = 0
            let rc: Int32 = data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return Int32(XNUSU_ERR_INVALID.rawValue)
                }
                return xnusu_mgr_install_zip(base, data.count, &outBuf, outBuf.count, &osErr)
            }
            let jsonText = String(cString: outBuf)
            var msg = jsonText.isEmpty ? xnusuErrLabel(rc, errno: osErr) : jsonText
            if let jdata = jsonText.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: jdata) as? [String: Any],
               let m = obj["message"] as? String {
                msg = m
            }
            let finalMsg = msg
            await MainActor.run {
                self.installInProgress = false
                if rc == 0 {
                    self.pendingRestart = true
                    self.showBanner(finalMsg + "（重启 SpringBoard 后生效）", isError: false)
                } else {
                    self.showBanner("安装失败：\(finalMsg)", isError: true)
                }
                self.refreshAll()
            }
        }
    }

    func requestRespring() {
        Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_RESPRING.rawValue), timeoutMs: 15000)
            await MainActor.run {
                if r.rc == 0 && r.errCode == 0 {
                    self.pendingRestart = false
                    self.showBanner("已向 SpringBoard 发送重启信号", isError: false)
                } else {
                    self.showBanner("Respring 失败：\(xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))", isError: true)
                }
            }
        }
    }

    func requestReboot() {
        Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_REBOOT.rawValue), timeoutMs: 15000)
            await MainActor.run {
                if r.rc == 0 && r.errCode == 0 {
                    self.showBanner("已提交整机重启请求", isError: false)
                } else {
                    self.showBanner("重启失败：\(xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))", isError: true)
                }
            }
        }
    }

    func fetchModHealth() {
        guard status.connected else { return }
        Task.detached(priority: .utility) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_GET_MOD_HEALTH.rawValue), timeoutMs: 10000)
            var warnings: [ModHealthWarning] = []
            var pending = false
            if r.rc == 0, let d = r.data,
               let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                pending = ((obj["pending_restart"] as? Int) ?? 0) != 0
                if let arr = obj["warnings"] as? [[String: Any]] {
                    for item in arr {
                        let mid = item["id"] as? String ?? ""
                        let lvl = item["level"] as? String ?? "warn"
                        let msg = item["message"] as? String ?? ""
                        warnings.append(ModHealthWarning(moduleId: mid, level: lvl, message: msg))
                    }
                }
            }
            let finalWarnings = warnings
            let finalPending = pending
            await MainActor.run {
                self.modHealthWarnings = finalWarnings
                if finalPending { self.pendingRestart = true }
            }
        }
    }

    func loadCustomTemplates() {
        guard status.connected else { return }
        Task.detached(priority: .utility) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_GET_PROFILES.rawValue), timeoutMs: 10000)
            var loaded: [RuleTemplate] = []
            if r.rc == 0, let d = r.data,
               let dec = try? JSONDecoder().decode([RuleTemplate].self, from: d) {
                loaded = dec.filter { !$0.isBuiltin }
            }
            let finalLoaded = loaded
            await MainActor.run {
                self.customTemplates = finalLoaded
            }
        }
    }

    func saveCustomTemplate(name: String, profile: UInt32) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var next = customTemplates
        next.append(RuleTemplate(id: UUID().uuidString, name: trimmed, profile: profile, isBuiltin: false))
        persistCustomTemplates(next)
    }

    func deleteCustomTemplate(id: String) {
        let next = customTemplates.filter { $0.id != id }
        persistCustomTemplates(next)
    }

    private func persistCustomTemplates(_ next: [RuleTemplate]) {
        guard let payload = try? JSONEncoder().encode(next) else { return }
        Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_SET_PROFILES.rawValue), reqData: payload, timeoutMs: 12000)
            await MainActor.run {
                if r.rc == 0 && r.errCode == 0 {
                    self.customTemplates = next
                    self.showBanner("已保存能力模板", isError: false)
                } else {
                    self.showBanner("保存模板失败：\(xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))", isError: true)
                }
            }
        }
    }

    func fetchInstalledApps() async -> (apps: [AppEntry], error: String?) {
        await Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_LIST_APPS.rawValue), timeoutMs: 30000)
            guard r.rc == 0, r.errCode == 0, let d = r.data else {
                return ([], xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))
            }
            guard let arr = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else {
                return ([], "解析应用列表 JSON 失败")
            }
            let items: [AppEntry] = arr.compactMap { dict in
                guard let execPath = dict["exec_path"] as? String, !execPath.isEmpty else { return nil }
                return AppEntry(
                    name: dict["name"] as? String ?? execPath,
                    bundleId: dict["bundle_id"] as? String ?? "",
                    execPath: execPath,
                    realPath: dict["real_path"] as? String ?? execPath,
                    cdhash: dict["cdhash"] as? String ?? "",
                    signingId: dict["signing_id"] as? String ?? "",
                    teamId: dict["team_id"] as? String ?? "",
                    isSystem: dict["is_system"] as? Bool ?? false,
                    readable: dict["readable"] as? Bool ?? false
                )
            }
            return (items, nil)
        }.value
    }

    func disableAllModsAndRespring() {
        Task.detached(priority: .userInitiated) {
            let r1 = Self.callRpcRaw(op: UInt32(XNUSU_RPC_DISABLE_ALL_MODS.rawValue), timeoutMs: 15000)
            if r1.rc != 0 || r1.errCode != 0 {
                await MainActor.run {
                    self.showBanner("禁用全部模块失败：\(xnusuErrLabel(r1.rc != 0 ? r1.rc : r1.errCode, errno: r1.osErr))", isError: true)
                }
                return
            }
            let _ = Self.callRpcRaw(op: UInt32(XNUSU_RPC_RESPRING.rawValue), timeoutMs: 15000)
            await MainActor.run {
                self.pendingRestart = false
                self.showBanner("已禁用全部模块并重启 SpringBoard", isError: false)
                self.refreshAll()
            }
        }
    }

    func runModuleAction(moduleId: String, args: [String] = []) async -> (ok: Bool, exitCode: Int32, output: String) {
        let reqData = args.isEmpty ? nil : args.joined(separator: "\n").data(using: .utf8)
        return await Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_MOD_ACTION.rawValue), meta: moduleId, reqData: reqData, timeoutMs: 25000)
            if r.rc != 0 {
                return (false, -1, xnusuErrLabel(r.rc, errno: r.osErr))
            }
            if let d = r.data,
               let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                let ok = obj["ok"] as? Bool ?? (r.errCode == 0 && r.exitCode == 0)
                let ec = Int32((obj["exit_code"] as? Int) ?? Int(r.exitCode))
                let out = obj["output"] as? String ?? ""
                return (ok, ec, out)
            }
            return (r.errCode == 0 && r.exitCode == 0, r.exitCode, String(data: r.data ?? Data(), encoding: .utf8) ?? "")
        }.value
    }

    func getModuleConfig(moduleId: String) async -> String {
        await Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_MOD_CFG_GET.rawValue), meta: moduleId, timeoutMs: 12000)
            if r.rc == 0, let d = r.data, let s = String(data: d, encoding: .utf8), !s.isEmpty {
                return s
            }
            return "{}"
        }.value
    }

    func setModuleConfig(moduleId: String, json: String) async -> (ok: Bool, message: String) {
        guard let d = json.data(using: .utf8), d.count <= 40 * 1024 else {
            return (false, "配置超出 40 KiB 限制")
        }
        return await Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_MOD_CFG_SET.rawValue), meta: moduleId, reqData: d, timeoutMs: 12000)
            if r.rc == 0 && r.errCode == 0 {
                return (true, "ok")
            }
            return (false, xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))
        }.value
    }

    func exportBackupJson() async -> (url: URL?, error: String?) {
        await Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_EXPORT_BACKUP.rawValue), timeoutMs: 25000)
            guard r.rc == 0, r.errCode == 0, let d = r.data else {
                return (nil, xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))
            }
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("xnusu-backup.json")
            do {
                try d.write(to: tmp, options: .atomic)
                return (tmp, nil)
            } catch {
                return (nil, error.localizedDescription)
            }
        }.value
    }

    func importBackupJson(from url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        Task.detached(priority: .userInitiated) {
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let data: Data
            do {
                data = try Data(contentsOf: url)
            } catch {
                await MainActor.run {
                    self.showBanner("读取备份文件失败：\(error.localizedDescription)", isError: true)
                }
                return
            }
            guard data.count <= 40 * 1024 else {
                await MainActor.run {
                    self.showBanner("备份文件超过 40 KiB 内联上限", isError: true)
                }
                return
            }
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_IMPORT_BACKUP.rawValue), reqData: data, timeoutMs: 25000)
            var msg = xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr)
            if let d = r.data,
               let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
               let m = obj["message"] as? String {
                msg = m
            }
            let finalMsg = msg
            await MainActor.run {
                if r.rc == 0 && r.errCode == 0 {
                    self.pendingRestart = true
                    self.showBanner(finalMsg, isError: false)
                    self.refreshAll()
                } else {
                    self.showBanner("恢复备份失败：\(finalMsg)", isError: true)
                }
            }
        }
    }

    func exportBugreportZip() async -> (url: URL?, error: String?) {
        await Task.detached(priority: .userInitiated) {
            let r = Self.callRpcRaw(op: UInt32(XNUSU_RPC_EXPORT_BUGREPORT.rawValue), timeoutMs: 30000)
            guard r.rc == 0, r.errCode == 0, let d = r.data, !d.isEmpty else {
                return (nil, xnusuErrLabel(r.rc != 0 ? r.rc : r.errCode, errno: r.osErr))
            }
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("xnusu-bugreport.zip")
            do {
                try d.write(to: tmp, options: .atomic)
                return (tmp, nil)
            } catch {
                return (nil, error.localizedDescription)
            }
        }.value
    }

    func checkModuleUpdate(_ mod: ModuleDiskItem) async -> (info: ModuleUpdateInfo?, error: String?) {
        guard let url = URL(string: mod.updateJson), url.scheme == "https" else {
            return (nil, "updateJson 不是有效的 HTTPS 地址")
        }
        do {
            var req = URLRequest(url: url, timeoutInterval: 10)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            let (data, resp) = try await URLSession.shared.data(for: req)
            if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                return (nil, "HTTP \(http.statusCode)")
            }
            guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return (nil, "updateJson 格式无效")
            }
            let ver = obj["version"] as? String ?? ""
            let vc = UInt32((obj["versionCode"] as? Int) ?? 0)
            let zipUrl = obj["zipUrl"] as? String ?? ""
            let changelog = obj["changelog"] as? String ?? ""
            return (ModuleUpdateInfo(
                id: mod.moduleId,
                version: ver,
                versionCode: vc,
                zipUrl: zipUrl,
                changelog: changelog,
                hasUpdate: vc > mod.versionCode
            ), nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    func nextRuleId() -> UInt32 {
        (rules.map(\.ruleId).max() ?? 0) + 1
    }

    func isSelfManagerRule(_ rule: AllowRuleItem) -> Bool {
        if (rule.profile & XnuSUProfile.manager) == 0 { return false }
        if rule.execPath == selfExec { return true }
        let wc = "/private/var/containers/Bundle/Application/*/"
        if rule.matchMode == 0 && rule.execPath.hasPrefix(wc) {
            let tail = String(rule.execPath.dropFirst(wc.count))
            return selfExec.hasSuffix("/" + tail)
        }
        return false
    }

    func parseDiagValue(_ key: String) -> String? {
        guard let firstLine = diagString.split(separator: "\n").first else { return nil }
        for token in firstLine.split(separator: " ") {
            if let eq = token.firstIndex(of: "=") {
                if String(token[..<eq]) == key {
                    return String(token[token.index(after: eq)...])
                }
            }
        }
        return nil
    }

    func diagEvents() -> [String] {
        diagString.split(separator: "\n").dropFirst().map(String.init)
    }

    func bootArgValue(_ key: String) -> String {
        for token in bootArgs.split(separator: " ") {
            if token == key { return "开启" }
            if token.hasPrefix(key + "=") {
                return String(token.dropFirst(key.count + 1))
            }
        }
        return "未设置"
    }

    private func showBanner(_ text: String, isError: Bool) {
        bannerMessage = text
        bannerIsError = isError
    }
}
