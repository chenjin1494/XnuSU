// SPDX-License-Identifier: MIT
import SwiftUI

struct ContentView: View {
    @StateObject private var store = XnuSUStore()

    var body: some View {
        VStack(spacing: 0) {
            if let msg = store.bannerMessage {
                HStack {
                    Image(systemName: store.bannerIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                    Text(msg).font(.subheadline)
                    Spacer()
                    Button {
                        store.bannerMessage = nil
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .foregroundStyle(store.bannerIsError ? .red : .green)
                .background((store.bannerIsError ? Color.red : Color.green).opacity(0.12))
            }

            TabView {
                NavigationStack {
                    StatusView(store: store)
                        .navigationTitle("XnuSU 概览")
                }
                .tabItem {
                    Label("概览", systemImage: "gauge.with.dots.needle.67percent")
                }

                NavigationStack {
                    AllowlistView(store: store)
                        .navigationTitle("授权白名单")
                        .toolbar {
                            Button { store.refreshAll() } label: { Image(systemName: "arrow.clockwise") }
                        }
                }
                .tabItem {
                    Label("授权", systemImage: "checkmark.shield")
                }

                NavigationStack {
                    ModulesView(store: store)
                        .navigationTitle("模块与规则")
                        .toolbar {
                            Button { store.refreshAll() } label: { Image(systemName: "arrow.clockwise") }
                        }
                }
                .tabItem {
                    Label("模块", systemImage: "puzzlepiece.extension")
                }

                NavigationStack {
                    LogsView(store: store)
                        .navigationTitle("诊断与日志")
                        .toolbar {
                            Button { store.refreshAll() } label: { Image(systemName: "arrow.clockwise") }
                        }
                }
                .tabItem {
                    Label("诊断", systemImage: "terminal")
                }
            }
        }
        .onAppear {
            store.refreshAll()
        }
    }
}
