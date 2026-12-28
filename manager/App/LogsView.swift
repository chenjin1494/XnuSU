// SPDX-License-Identifier: MIT
import SwiftUI
import UIKit

struct LogsView: View {
    @ObservedObject var store: XnuSUStore
    @State private var copiedNote = false

    private let trackedArgs = ["xnusu", "xnusu-safe", "jb", "appsync", "fingerprint"]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                bootArgsCard
                diagCard
                kernelLogCard
                fileLogCard
            }
            .padding(20)
        }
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
                let events = store.diagEvents()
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
                Text(store.kernelLogText)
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
