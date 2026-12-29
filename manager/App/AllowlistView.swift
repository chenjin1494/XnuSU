// SPDX-License-Identifier: MIT
import SwiftUI

struct AllowlistView: View {
    @ObservedObject var store: XnuSUStore
    @State private var editingRule: AllowRuleItem?
    @State private var showEditor = false
    @State private var deleteTarget: AllowRuleItem?
    @State private var searchText = ""

    private var filteredRules: [AllowRuleItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if q.isEmpty { return store.rules }
        return store.rules.filter {
            $0.execPath.localizedCaseInsensitiveContains(q) ||
            $0.signingId.localizedCaseInsensitiveContains(q) ||
            $0.teamId.localizedCaseInsensitiveContains(q) ||
            $0.note.localizedCaseInsensitiveContains(q) ||
            $0.cdhashHex.localizedCaseInsensitiveContains(q) ||
            String($0.ruleId).contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            if !store.status.connected {
                ContentUnavailableView(
                    "内核通道未连接",
                    systemImage: "lock.slash",
                    description: Text("请确认当前管理器已在白名单中获授 manager (0x40) 权限。")
                )
            } else {
                List {
                    if let err = store.allowError {
                        Section { Text("读取白名单失败：\(err)").foregroundStyle(.red) }
                    }
                    Section {
                        if filteredRules.isEmpty {
                            ContentUnavailableView(
                                store.rules.isEmpty ? "暂无授权规则" : "没有匹配的规则",
                                systemImage: store.rules.isEmpty ? "checkmark.shield" : "magnifyingglass",
                                description: Text(store.rules.isEmpty ? "轻点加号添加第一条规则。" : "试试其他应用名、路径或 ID。")
                            )
                        } else {
                            ForEach(filteredRules) { rule in
                                ruleRow(rule)
                            }
                        }
                    } header: {
                        FlowRow {
                            Text("白名单 · \(filteredRules.count) / \(store.rules.count) 条")
                            Text("版本 \(store.rulesGen)").monospacedDigit()
                        }
                    }
                }
                .managerList()
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("新增规则", systemImage: "plus") {
                            editingRule = nil
                            showEditor = true
                        }
                    }
                }
                .searchable(text: $searchText, prompt: "搜索路径、ID、备注或 CDHash")
                .task {
                    store.loadCustomTemplates()
                }
            }
        }
        .sheet(isPresented: $showEditor) {
            RuleEditorSheet(
                store: store,
                initial: editingRule,
                defaultId: editingRule?.ruleId ?? store.nextRuleId()
            )
        }
        .alert("删除规则 #\(deleteTarget?.ruleId ?? 0)？", isPresented: Binding(
            get: { deleteTarget != nil },
            set: { if !$0 { deleteTarget = nil } }
        )) {
            Button("取消", role: .cancel) { deleteTarget = nil }
            Button("删除", role: .destructive) {
                if let target = deleteTarget {
                    store.deleteRule(id: target.ruleId)
                }
                deleteTarget = nil
            }
        } message: {
            Text(deleteTarget?.execPath ?? "")
        }
    }

    private func ruleRow(_ rule: AllowRuleItem) -> some View {
        let isSelf = store.isSelfManagerRule(rule)
        let name = rule.note.isEmpty ? (rule.execPath as NSString).lastPathComponent : rule.note
        let identity = rule.matchMode == 0 ? rule.cdhashHex : rule.matchMode == 1 ? rule.signingId : rule.teamId
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                if isSelf {
                    ManagerMark(size: 44)
                } else {
                    SymbolTile(symbol: rule.enabled ? "checkmark.shield.fill" : "shield.slash",
                               color: rule.enabled ? ManagerStyle.accent : .secondary, size: 44)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(name).font(.headline)
                    Text("#\(rule.ruleId)  ·  \(rule.modeLabel)  ·  0x\(String(rule.profile, radix: 16))")
                        .font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                Toggle("启用\(name)", isOn: Binding(
                    get: { rule.enabled },
                    set: { _ in store.toggleRule(rule) }
                ))
                .labelsHidden()
                .disabled(isSelf)
            }
            FlowRow(spacing: 6) {
                if isSelf { Tag(text: "当前管理器", color: .blue) }
                ForEach(XnuSUProfile.badges(for: rule.profile), id: \.self) { badge in
                    Tag(text: badge, color: badge == "root" ? .red : ManagerStyle.accent)
                }
            }
            VStack(alignment: .leading, spacing: 5) {
                Text(rule.execPath)
                Text("\(rule.modeLabel): \(identity)").foregroundStyle(.secondary)
            }
            .font(.caption.monospaced())
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(ManagerStyle.canvas, in: RoundedRectangle(cornerRadius: 12))
            HStack {
                Button("编辑", systemImage: "pencil") {
                    editingRule = rule
                    showEditor = true
                }
                .buttonStyle(.bordered)
                Spacer()
                Button("删除", systemImage: "trash", role: .destructive) {
                    deleteTarget = rule
                }
                .buttonStyle(.borderless)
                .tint(.red)
                .disabled(isSelf)
            }
            .font(.subheadline)
        }
        .padding(.vertical, 10)
    }
}

private struct RuleEditorSheet: View {
    @ObservedObject var store: XnuSUStore
    @Environment(\.dismiss) private var dismiss

    let initial: AllowRuleItem?
    @State private var ruleIdText: String
    @State private var enabled: Bool
    @State private var matchMode: UInt8
    @State private var execPath: String
    @State private var cdhashHex: String
    @State private var signingId: String
    @State private var teamId: String
    @State private var note: String
    @State private var profile: UInt32
    @State private var validationError: String?
    @State private var showAppPicker = false
    @State private var showSaveTpl = false
    @State private var newTplName = ""

    init(store: XnuSUStore, initial: AllowRuleItem?, defaultId: UInt32) {
        self.store = store
        self.initial = initial
        _ruleIdText = State(initialValue: String(defaultId))
        _enabled = State(initialValue: initial?.enabled ?? true)
        _matchMode = State(initialValue: initial?.matchMode ?? 0)
        _execPath = State(initialValue: initial?.execPath ?? "")
        _cdhashHex = State(initialValue: initial?.cdhashHex ?? "")
        _signingId = State(initialValue: initial?.signingId ?? "")
        _teamId = State(initialValue: initial?.teamId ?? "")
        _note = State(initialValue: initial?.note ?? "")
        _profile = State(initialValue: initial?.profile ?? XnuSUProfile.moduleView)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("快速填充与模板") {
                    Button {
                        showAppPicker = true
                    } label: {
                        Label("从已安装应用选择", systemImage: "app.badge.checkmark")
                    }
                    FlowRow {
                        ForEach(RuleTemplate.builtins + store.customTemplates) { tpl in
                            HStack(spacing: 4) {
                                Button(tpl.name) {
                                    profile = tpl.profile
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                if !tpl.isBuiltin {
                                    Button {
                                        store.deleteCustomTemplate(id: tpl.id)
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("删除模板\(tpl.name)")
                                }
                            }
                        }
                        Button {
                            newTplName = ""
                            showSaveTpl = true
                        } label: {
                            Label("存为模板", systemImage: "bookmark.badge.plus")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(.vertical, 4)
                }

                Section("基础信息") {
                    TextField("规则 ID (> 0)", text: $ruleIdText)
                        .keyboardType(.numberPad)
                    Toggle("启用规则", isOn: $enabled)
                    Picker("匹配模式", selection: $matchMode) {
                        Text("CDHash (推荐)").tag(UInt8(0))
                        Text("Signing ID").tag(UInt8(1))
                        Text("Team ID").tag(UInt8(2))
                    }
                    TextField("规范绝对路径（CDHash 支持 /private/var/containers/Bundle/Application/*/App.app/App）", text: $execPath)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.footnote.monospaced())
                    if matchMode == 0 {
                        TextField("40 位十六进制 CDHash", text: $cdhashHex)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .font(.footnote.monospaced())
                    } else if matchMode == 1 {
                        TextField("Signing ID", text: $signingId)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    } else {
                        TextField("Team ID", text: $teamId)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    }
                    TextField("备注（可选）", text: $note)
                }

                Section("能力位 (0x\(String(profile, radix: 16)))") {
                    ForEach(XnuSUProfile.allFlags) { item in
                        Toggle(isOn: Binding(
                            get: { (profile & item.bit) != 0 },
                            set: { on in
                                if on { profile |= item.bit } else { profile &= ~item.bit }
                            }
                        )) {
                            VStack(alignment: .leading) {
                                Text("\(item.title) (\(item.shortName))")
                                    .foregroundStyle(item.reserved ? .secondary : .primary)
                                Text(item.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(item.reserved && (profile & item.bit) == 0)
                    }
                }

                if let err = validationError {
                    Section {
                        Text(err).foregroundStyle(.red)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(ManagerStyle.canvas)
            .navigationBarTitleDisplayMode(.inline)
            .navigationTitle(initial == nil ? "新增白名单规则" : "编辑规则 #\(initial!.ruleId)")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") { save() }
                }
            }
            .sheet(isPresented: $showAppPicker) {
                AppPickerSheet(store: store) { app in
                    execPath = app.execPath
                    if !app.cdhash.isEmpty && !app.isSystem {
                        matchMode = 0
                        cdhashHex = app.cdhash
                    } else if !app.signingId.isEmpty {
                        matchMode = 1
                        signingId = app.signingId
                    } else if !app.cdhash.isEmpty {
                        matchMode = 0
                        cdhashHex = app.cdhash
                    }
                    if !app.teamId.isEmpty { teamId = app.teamId }
                    if note.trimmingCharacters(in: .whitespaces).isEmpty {
                        note = app.name
                    }
                }
            }
            .alert("保存当前能力位为模板", isPresented: $showSaveTpl) {
                TextField("模板名称", text: $newTplName)
                Button("取消", role: .cancel) {}
                Button("保存") {
                    store.saveCustomTemplate(name: newTplName, profile: profile)
                }
            } message: {
                Text(String(format: "将保存掩码 0x%x。", profile))
            }
        }
    }

    private func save() {
        guard let rid = UInt32(ruleIdText.trimmingCharacters(in: .whitespaces)), rid > 0 else {
            validationError = "规则 ID 必须是大于 0 的整数。"
            return
        }
        let path = execPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let wc = "/private/var/containers/Bundle/Application/*/"
        let isValidWc = matchMode == 0 && path.hasPrefix(wc) &&
            !path.dropFirst(wc.count).isEmpty &&
            !path.dropFirst(wc.count).contains("*")
        guard path.hasPrefix("/"), !path.contains("/../"), !path.contains("/./"),
              !path.hasSuffix("/"), (isValidWc || !path.contains("*")) else {
            validationError = "路径必须为规范绝对路径（仅 CDHash 模式允许容器单段通配 /*/）。"
            return
        }
        let cdh = cdhashHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if matchMode == 0 {
            let hexSet = CharacterSet(charactersIn: "0123456789abcdef")
            guard cdh.count == 40, cdh.unicodeScalars.allSatisfy({ hexSet.contains($0) }) else {
                validationError = "CDHash 模式需要准确的 40 位十六进制字符串。"
                return
            }
        } else if matchMode == 1 && signingId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            validationError = "Signing ID 不能为空。"
            return
        } else if matchMode == 2 && teamId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            validationError = "Team ID 不能为空。"
            return
        }

        validationError = nil
        let item = AllowRuleItem(
            ruleId: rid,
            enabled: enabled,
            matchMode: matchMode,
            profile: profile,
            cdhashHex: cdh,
            execPath: path,
            signingId: signingId,
            teamId: teamId,
            note: note
        )
        if let errMsg = store.upsertRule(item) {
            validationError = errMsg
        } else {
            dismiss()
        }
    }
}
