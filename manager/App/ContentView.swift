// SPDX-License-Identifier: MIT
import SwiftUI

struct ContentView: View {
    @StateObject private var store = XnuSUStore()

    var body: some View {
        TabView {
            Tab("概览", systemImage: "square.grid.2x2") {
                page("XnuSU") { StatusView(store: store) }
            }
            Tab("授权", systemImage: "checkmark.shield") {
                page("授权白名单") { AllowlistView(store: store) }
            }
            Tab("模块", systemImage: "shippingbox") {
                page("模块与规则") { ModulesView(store: store) }
            }
            Tab("诊断", systemImage: "waveform.path.ecg") {
                page("诊断与日志") { LogsView(store: store) }
            }
        }
        .tabViewStyle(.sidebarAdaptable)
        .tint(ManagerStyle.accent)
        .onAppear { store.refreshAll() }
    }

    private func page<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        NavigationStack {
            content()
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            store.refreshAll()
                        } label: {
                            if store.isBusy {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("刷新", systemImage: "arrow.clockwise")
                            }
                        }
                        .accessibilityLabel(store.isBusy ? "正在刷新" : "刷新")
                        .disabled(store.isBusy)
                    }
                }
                .safeAreaInset(edge: .top, spacing: 0) {
                    if let message = store.bannerMessage {
                        HStack(spacing: 12) {
                            SymbolTile(symbol: store.bannerIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill",
                                       color: store.bannerIsError ? .red : ManagerStyle.accent)
                            Text(message).font(.subheadline).textSelection(.enabled)
                            Spacer(minLength: 0)
                            Button("关闭提示", systemImage: "xmark.circle.fill") {
                                store.bannerMessage = nil
                            }
                            .labelStyle(.iconOnly)
                            .foregroundStyle(.secondary)
                            .frame(width: 44, height: 44)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                        .frame(maxWidth: ManagerStyle.maxWidth)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 6)
                    }
                }
        }
    }
}
