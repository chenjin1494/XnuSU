// SPDX-License-Identifier: MIT
// Offline module WebUI sheet backed by WKURLSchemeHandler (xnusu-mod://<module-id>/)
// and a strictly scoped window.xnusu JS Bridge (NO arbitrary root shell).
import SwiftUI
import WebKit

private final class ModuleSchemeHandler: NSObject, WKURLSchemeHandler {
    let moduleId: String
    let webrootRealPath: String
    weak var webView: WKWebView?

    init(moduleId: String) {
        self.moduleId = moduleId
        let raw = "/private/var/db/.xnusu.4b8f1d7c/modules/\(moduleId)/webroot"
        if let resolved = realpath(raw, nil) {
            self.webrootRealPath = String(cString: resolved)
            free(resolved)
        } else {
            self.webrootRealPath = URL(fileURLWithPath: raw).standardizedFileURL.path
        }
    }

    private func sendError(_ task: WKURLSchemeTask, status: Int, text: String) {
        guard let url = task.request.url else {
            task.didFailWithError(NSError(domain: "XnuSUWebUI", code: status,
                userInfo: [NSLocalizedDescriptionKey: text]))
            return
        }
        let escaped = text
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
        let html = "<!doctype html><html><meta charset='utf-8'><body style='font-family:-apple-system;padding:24px'><h3>WebUI 加载失败 (\(status))</h3><pre style='white-space:pre-wrap;background:#f2f2f7;padding:12px;border-radius:8px'>\(escaped)</pre></body></html>"
        let body = Data(html.utf8)
        let resp = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "text/html; charset=utf-8", "Content-Length": "\(body.count)"]
        )!
        task.didReceive(resp)
        task.didReceive(body)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard let reqUrl = urlSchemeTask.request.url,
              reqUrl.scheme?.lowercased() == "xnusu-mod",
              reqUrl.host?.lowercased() == moduleId.lowercased() else {
            sendError(urlSchemeTask, status: 403, text: "跨模块或非法协议访问已拦截")
            return
        }
        var relPath = reqUrl.path
        if relPath.isEmpty || relPath == "/" { relPath = "/index.html" }
        if relPath.contains("..") || relPath.contains("\0") || relPath.contains("\\") {
            sendError(urlSchemeTask, status: 400, text: "非法路径遍历已拦截: \(relPath)")
            return
        }
        let trimmed = relPath.hasPrefix("/") ? String(relPath.dropFirst()) : relPath
        let joined = (webrootRealPath as NSString).appendingPathComponent(trimmed)
        let targetPath: String
        if let resolved = realpath(joined, nil) {
            targetPath = String(cString: resolved)
            free(resolved)
        } else {
            targetPath = URL(fileURLWithPath: joined).standardizedFileURL.path
        }
        let basePrefix = webrootRealPath.hasSuffix("/") ? webrootRealPath : (webrootRealPath + "/")
        guard targetPath.hasPrefix(basePrefix) else {
            sendError(urlSchemeTask, status: 403, text: "越界路径访问已拦截: \(targetPath)\nroot=\(basePrefix)")
            return
        }
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: targetPath))
            let ext = (targetPath as NSString).pathExtension
            let mime = Self.mimeType(for: ext)
            let isText = mime.hasPrefix("text/") || mime.contains("json") || mime.contains("javascript")
            let contentType = isText ? "\(mime); charset=utf-8" : mime
            let resp = HTTPURLResponse(
                url: reqUrl,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": contentType, "Content-Length": "\(data.count)"]
            )!
            urlSchemeTask.didReceive(resp)
            urlSchemeTask.didReceive(data)
            urlSchemeTask.didFinish()
        } catch {
            sendError(urlSchemeTask, status: 404, text: "读取失败: \(targetPath)\n\(error.localizedDescription)")
        }
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {}

    private static func mimeType(for ext: String) -> String {
        switch ext.lowercased() {
        case "html", "htm": return "text/html"
        case "js", "mjs": return "application/javascript"
        case "css": return "text/css"
        case "json": return "application/json"
        case "svg": return "image/svg+xml"
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "woff2": return "font/woff2"
        default: return "application/octet-stream"
        }
    }
}

private final class ModuleWebBridge: NSObject, WKScriptMessageHandler, WKNavigationDelegate {
    let moduleId: String
    let store: XnuSUStore
    let onRequestRespring: () -> Void
    weak var webView: WKWebView?

    init(moduleId: String, store: XnuSUStore, onRequestRespring: @escaping () -> Void) {
        self.moduleId = moduleId
        self.store = store
        self.onRequestRespring = onRequestRespring
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        if url.scheme?.lowercased() == "xnusu-mod" && url.host?.lowercased() == moduleId.lowercased() {
            decisionHandler(.allow)
        } else if url.absoluteString == "about:blank" {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
        }
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let escaped = error.localizedDescription
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
        webView.loadHTMLString("<!doctype html><html><meta charset='utf-8'><body style='font-family:-apple-system;padding:24px'><h3>导航失败</h3><pre>\(escaped)</pre></body></html>", baseURL: nil)
    }

    func webView(_ webView: WKWebView, webContentProcessDidTerminate webView2: WKWebView) {
        webView.loadHTMLString("<!doctype html><html><meta charset='utf-8'><body style='font-family:-apple-system;padding:24px'><h3>WebContent 进程已退出</h3></body></html>", baseURL: nil)
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "xnusuBridge",
              let body = message.body as? [String: Any],
              let cbId = body["id"] as? Int,
              let cmd = body["cmd"] as? String else { return }

        Task { @MainActor in
            switch cmd {
            case "getEnv":
                let env: [String: Any] = [
                    "moduleId": self.moduleId,
                    "osBuild": "24C101",
                    "safeMode": self.store.status.safeModeActive,
                    "connected": self.store.status.connected,
                ]
                self.resolve(cbId, value: env)
            case "getConfig":
                let cfgText = await self.store.getModuleConfig(moduleId: self.moduleId)
                let parsed = (cfgText.data(using: .utf8).flatMap { try? JSONSerialization.jsonObject(with: $0) }) ?? [:]
                self.resolve(cbId, value: parsed)
            case "setConfig":
                let obj = body["payload"] ?? [:]
                guard JSONSerialization.isValidJSONObject(obj),
                      let d = try? JSONSerialization.data(withJSONObject: obj),
                      let s = String(data: d, encoding: .utf8) else {
                    self.resolve(cbId, value: ["ok": false, "message": "无效 JSON 对象"])
                    return
                }
                let res = await self.store.setModuleConfig(moduleId: self.moduleId, json: s)
                self.resolve(cbId, value: ["ok": res.ok, "message": res.message])
            case "runAction":
                let args = (body["args"] as? [String]) ?? []
                let res = await self.store.runModuleAction(moduleId: self.moduleId, args: args)
                self.resolve(cbId, value: ["ok": res.ok, "exit_code": res.exitCode, "output": res.output])
            case "requestRespring":
                self.onRequestRespring()
                self.resolve(cbId, value: ["ok": true, "pendingConfirmation": true])
            default:
                self.resolve(cbId, value: ["ok": false, "message": "未知接口: \(cmd)"])
            }
        }
    }

    @MainActor
    private func resolve(_ id: Int, value: Any) {
        guard let d = try? JSONSerialization.data(withJSONObject: value),
              let json = String(data: d, encoding: .utf8) else { return }
        webView?.evaluateJavaScript("window.__xnusuResolve && window.__xnusuResolve(\(id), \(json));", completionHandler: nil)
    }
}

private struct ModuleWebContainer: UIViewRepresentable {
    let moduleId: String
    @ObservedObject var store: XnuSUStore
    let onRequestRespring: () -> Void

    final class Coordinator {
        let handler: ModuleSchemeHandler
        let bridge: ModuleWebBridge
        init(moduleId: String, store: XnuSUStore, onRequestRespring: @escaping () -> Void) {
            self.handler = ModuleSchemeHandler(moduleId: moduleId)
            self.bridge = ModuleWebBridge(moduleId: moduleId, store: store, onRequestRespring: onRequestRespring)
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(moduleId: moduleId, store: store, onRequestRespring: onRequestRespring)
    }

    func makeUIView(context: Context) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()
        cfg.setURLSchemeHandler(context.coordinator.handler, forURLScheme: "xnusu-mod")

        let js = """
        (function(){
          let seq = 1;
          const cbs = {};
          window.__xnusuResolve = function(id, val){
            const fn = cbs[id];
            if (fn) { delete cbs[id]; fn(val); }
          };
          function call(cmd, extra){
            return new Promise(function(resolve){
              const id = seq++;
              cbs[id] = resolve;
              window.webkit.messageHandlers.xnusuBridge.postMessage(Object.assign({id: id, cmd: cmd}, extra || {}));
            });
          }
          window.xnusu = {
            getEnv: function(){ return call('getEnv'); },
            getConfig: function(){ return call('getConfig'); },
            setConfig: function(obj){ return call('setConfig', {payload: obj}); },
            runAction: function(args){ return call('runAction', {args: Array.isArray(args) ? args : []}); },
            requestRespring: function(){ return call('requestRespring'); }
          };
        })();
        """
        let script = WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: true)
        cfg.userContentController.addUserScript(script)
        cfg.userContentController.add(context.coordinator.bridge, name: "xnusuBridge")

        let wv = WKWebView(frame: .zero, configuration: cfg)
        wv.navigationDelegate = context.coordinator.bridge
        context.coordinator.bridge.webView = wv
        context.coordinator.handler.webView = wv
        if let start = URL(string: "xnusu-mod://\(moduleId)/index.html") {
            wv.load(URLRequest(url: start))
        }
        return wv
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}

struct ModuleWebUIView: View {
    let module: ModuleDiskItem
    @ObservedObject var store: XnuSUStore
    @Environment(\.dismiss) private var dismiss
    @State private var confirmRespring = false

    var body: some View {
        NavigationStack {
            ModuleWebContainer(moduleId: module.moduleId, store: store) {
                confirmRespring = true
            }
            .navigationTitle("\(module.name.isEmpty ? module.moduleId : module.name) 面板")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
            .alert("重启 SpringBoard？", isPresented: $confirmRespring) {
                Button("取消", role: .cancel) {}
                Button("立即重启", role: .destructive) { store.requestRespring() }
            } message: {
                Text("模块面板申请重载 SpringBoard。")
            }
        }
    }
}
