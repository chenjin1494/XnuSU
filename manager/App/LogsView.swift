// SPDX-License-Identifier: MIT
import SwiftUI
import UIKit
import UniformTypeIdentifiers

private struct ShareItem: Identifiable {
    let id = UUID()
    let url: URL
}

private struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

struct LogsView: View {
    @ObservedObject var store: XnuSUStore
    @State private var searchText = ""
    @State private var shareItem: ShareItem?
    @State private var showImportBackup = false
    @State private var toolBusy = false

    private let trackedArgs = ["xnusu", "xnusu-safe", "jb", "appsync", "fingerprint"]

    private func filterLines(_ text: String) -> String {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if q.isEmpty { return text }
        let matched = text.split(separator: "\n", omittingEmptySubsequences: false)
            .filter { $0.localizedCaseInsensitiveContains(q) }
        return matched.joined(separator: "\n")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if store.status.connected {
                    toolsCard
                }
                bootArgsCard
                diagCard
                kernelLogCard
                fileLogCard
            }
            .frame(maxWidth: ManagerStyle.maxWidth)
            .padding(18)
            .frame(maxWidth: .infinity)
        }
        .background(ManagerStyle.canvas)
        .searchable(text: $searchText, prompt: "过滤日志与诊断关键词")
        .sheet(item: $shareItem) { item in
            ShareSheet(items: [item.url])
        }
        .fileImporter(
            isPresented: $showImportBackup,
            allowedContentTypes: [.json],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let u = urls.first { store.importBackupJson(from: u) }
            case .failure(let err):
                store.bannerIsError = true
                store.bannerMessage = "选择备份文件失败：\(err.localizedDescription)"
            }
        }
    }

    private var toolsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                PanelTitle(title: "备份与恢复", symbol: "square.and.arrow.up.on.square")
                if toolBusy { ProgressView().controlSize(.small) }
            }
            FlowRow(spacing: 10) {
                Button {
                    toolBusy = true
                    Task {
                        let res = await store.exportBackupJson()
                        toolBusy = false
                        if let u = res.url { shareItem = ShareItem(url: u) }
                        else { store.bannerIsError = true; store.bannerMessage = "导出备份失败：\(res.error ?? "未知")" }
                    }
                } label: {
                    Label("备份配置 JSON", systemImage: "arrow.down.doc")
                }
                .buttonStyle(.bordered)
                .disabled(toolBusy)

                Button {
                    showImportBackup = true
                } label: {
                    Label("恢复配置 JSON", systemImage: "arrow.up.doc")
                }
                .buttonStyle(.bordered)
                .disabled(toolBusy)

                Button {
                    toolBusy = true
                    Task {
                        let res = await store.exportBugreportZip()
                        toolBusy = false
                        if let u = res.url { shareItem = ShareItem(url: u) }
                        else { store.bannerIsError = true; store.bannerMessage = "导出诊断包失败：\(res.error ?? "未知")" }
                    }
                } label: {
                    Label("导出诊断包 ZIP", systemImage: "doc.zipper")
                }
                .buttonStyle(.borderedProminent)
                .disabled(toolBusy)
            }
        }
        .managerCard()
    }

    private var bootArgsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                PanelTitle(title: "内核启动参数", symbol: "cpu")
                Spacer()
                if !store.bootArgs.isEmpty {
                    CopyTextButton(value: store.bootArgs)
                }
            }
            if let err = store.bootArgsError {
                Text("读取提示：\(err)").font(.caption.monospaced()).foregroundStyle(.secondary)
            } else {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 94))], alignment: .leading, spacing: 8) {
                    ForEach(trackedArgs, id: \.self) { key in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(key).font(.caption).foregroundStyle(.secondary)
                            Text(store.bootArgValue(key)).font(.caption.bold().monospaced())
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(ManagerStyle.canvas, in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                Text(store.bootArgs)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .managerCard()
    }

    private var diagCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                PanelTitle(title: "内核诊断与事件", symbol: "waveform.path.ecg")
                Spacer()
                if !store.diagString.isEmpty {
                    CopyTextButton(value: store.diagString)
                }
            }
            if let err = store.diagError {
                Text("读取失败：\(err)").font(.caption.monospaced()).foregroundStyle(.secondary)
            } else {
                if let first = store.diagString.split(separator: "\n").first {
                    Text(String(first))
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
                let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
                let events = store.diagEvents().filter { q.isEmpty || $0.localizedCaseInsensitiveContains(q) }
                if !events.isEmpty {
                    Divider()
                    Text("最近事件（\(events.count)）").font(.caption.bold()).foregroundStyle(.secondary)
                    ForEach(Array(events.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
        }
        .managerCard()
    }

    private var kernelLogCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                PanelTitle(title: "守护进程日志 · 8 KiB", symbol: "doc.text")
                Spacer()
                if !store.kernelLogText.isEmpty {
                    CopyTextButton(value: store.kernelLogText)
                }
            }
            if let err = store.kernelLogError {
                Text("读取失败：\(err)").font(.caption.monospaced()).foregroundStyle(.secondary)
            } else if store.kernelLogText.isEmpty {
                Text("当前缓冲区为空（等待 xnusud 同步）。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                let shown = filterLines(store.kernelLogText)
                Text(shown.isEmpty ? "没有匹配的日志行。" : shown).consoleText()
            }
        }
        .managerCard()
    }

    private var fileLogCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            PanelTitle(title: "日志访问权限", symbol: "lock.doc")
            if let err = store.logError {
                Text("直读 /private/var/db/.xnusu.4b8f1d7c/var/log/xnusud.log 被拒（\(err)）。这是零 root 隔离下的预期安全状态。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                let shown = filterLines(store.logText)
                Text(shown.isEmpty ? "没有可显示的日志行。" : shown).consoleText()
            }
        }
        .managerCard()
    }
}

private struct CopyTextButton: View {
    let value: String
    @State private var copied = false

    var body: some View {
        Button(copied ? "已复制" : "复制", systemImage: copied ? "checkmark" : "doc.on.doc") {
            UIPasteboard.general.string = value
            copied = true
        }
        .font(.subheadline)
        .fixedSize()
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { copied = false }
        }
    }
}
