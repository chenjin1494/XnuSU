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
    @State private var copiedNote = false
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
            .padding(20)
        }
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
                Label("配置备份与诊断包导出", systemImage: "square.and.arrow.up.on.square")
                    .font(.headline)
                if toolBusy { ProgressView().controlSize(.small) }
            }
            HStack(spacing: 12) {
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
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var bootArgsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("内核启动参数", systemImage: "cpu")
                    .font(.headline)
                Spacer()
                if !store.bootArgs.isEmpty {
                    Button("复制") {
                        UIPasteboard.general.string = store.bootArgs
                        copiedNote = true
                    }
                    .buttonStyle(.borderless)
                }
            }
            if let err = store.bootArgsError {
                Text("读取提示：\(err)").font(.caption.monospaced()).foregroundStyle(.secondary)
            } else {
                HStack(spacing: 12) {
                    ForEach(trackedArgs, id: \.self) { key in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(key).font(.caption2).foregroundStyle(.secondary)
                            Text(store.bootArgValue(key)).font(.caption.bold().monospaced())
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Color(uiColor: .tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                Text(store.bootArgs)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var diagCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("内核诊断与环形事件缓冲", systemImage: "waveform.path.ecg")
                    .font(.headline)
                Spacer()
                if copiedNote {
                    Text("已复制").font(.caption).foregroundStyle(.green)
                }
                if !store.diagString.isEmpty {
                    Button("复制") {
                        UIPasteboard.general.string = store.diagString
                        copiedNote = true
                    }
                    .buttonStyle(.borderless)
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
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var kernelLogCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("守护进程日志（内核只读 8 KiB 缓冲）", systemImage: "doc.text")
                    .font(.headline)
                Spacer()
                if !store.kernelLogText.isEmpty {
                    Button("复制") {
                        UIPasteboard.general.string = store.kernelLogText
                        copiedNote = true
                    }
                    .buttonStyle(.borderless)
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
                Text(shown.isEmpty ? "没有匹配的日志行。" : shown)
                    .font(.caption2.monospaced())
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private var fileLogCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("磁盘日志直读隔离检查", systemImage: "lock.doc")
                .font(.headline)
            if let err = store.logError {
                Text("直读 /private/var/db/.xnusu.4b8f1d7c/var/log/xnusud.log 被拒（\(err)）。这是零 root 隔离下的预期安全状态。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text(store.logText)
                    .font(.caption2.monospaced())
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }
}
