import AppKit
import NetworkExtension
import SystemExtensions

enum FilterControl {
    static let providerID = "com.netguard.flowguard.filter"

    static func canManage(_ config: NEFilterProviderConfiguration?, enabled: Bool) -> Bool {
        guard let config else { return !enabled }
        return config.filterDataProviderBundleIdentifier == providerID &&
            config.filterSockets && !config.filterPackets && config.filterPacketProviderBundleIdentifier == nil
    }

    static func makeConfig() -> NEFilterProviderConfiguration {
        let config = NEFilterProviderConfiguration()
        config.filterSockets = true
        config.filterPackets = false
        config.filterDataProviderBundleIdentifier = providerID
        return config
    }
}

#if !NETGUARD_FILTER_TESTS
@main
final class FilterHost: NSObject, NSApplicationDelegate, OSSystemExtensionRequestDelegate {
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 278),
                                  styleMask: [.titled, .closable, .miniaturizable],
                                  backing: .buffered, defer: false)
    private let status = NSTextField(wrappingLabelWithString: "")
    private var buttons: [NSButton] = []
    private var requestInFlight: OSSystemExtensionRequest?
    private var enabling = false
    private let store = FlowStore()
    private var provisioned: Bool {
        let bundle = Bundle.main.bundleURL
        let profile = "Contents/embedded.provisionprofile"
        let nested = "Contents/Library/SystemExtensions/" + FilterControl.providerID + ".systemextension/"
        return bundle.resolvingSymlinksInPath().deletingLastPathComponent().path == "/Applications" &&
            [profile, nested + profile].allSatisfy {
                FileManager.default.isReadableFile(atPath: bundle.appendingPathComponent($0).path)
            }
    }

    static func main() {
        let app = NSApplication.shared
        let delegate = FilterHost()
        app.setActivationPolicy(.regular)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        window.title = "NetGuard · 应用级保护（测试版）"
        window.isReleasedWhenClosed = false
        let title = NSTextField(labelWithString: "Claude 新连接保护")
        title.font = .systemFont(ofSize: 23, weight: .semibold)
        let details = NSTextField(wrappingLabelWithString:
            "仅针对签名匹配的桌面版、Helper 和原生 Claude Code。出口未核验时阻止新连接。其他应用和已建立的连接仍由原有防护处理。")
        details.textColor = .secondaryLabelColor
        status.font = .systemFont(ofSize: 14, weight: .medium)
        buttons = [NSButton(title: "检查状态", target: self, action: #selector(check)),
                   NSButton(title: "启用保护…", target: self, action: #selector(activate)),
                   NSButton(title: "移除扩展…", target: self, action: #selector(remove))]
        let row = NSStackView(views: buttons)
        row.spacing = 12
        let stack = NSStackView(views: [title, details, status, row])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 18
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = window.contentView!
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 26),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -26),
            stack.centerYAnchor.constraint(equalTo: content.centerYAnchor),
            details.widthAnchor.constraint(equalTo: stack.widthAnchor),
            status.widthAnchor.constraint(equalTo: stack.widthAnchor),
            status.heightAnchor.constraint(greaterThanOrEqualToConstant: 48)
        ])
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        finish(provisioned ? "尚未检查。点击“检查状态”读取系统配置。" : "预览模式。需要已签名并放入应用程序目录的正式测试包。")
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func finish(_ message: String) {
        requestInFlight = nil
        status.stringValue = message
        buttons.forEach { $0.isEnabled = provisioned }
    }

    private func confirm(_ message: String, detail: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = message
        alert.informativeText = detail
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "继续")
        return provisioned && alert.runModal() == .alertSecondButtonReturn
    }

    private func withOwnedFilter(_ handle: @escaping (NEFilterManager) -> Void) {
        guard provisioned else { finish("缺少测试签名或描述文件。"); return }
        buttons.forEach { $0.isEnabled = false }
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            if let error { self.finish(error.localizedDescription); return }
            guard FilterControl.canManage(manager.providerConfiguration, enabled: manager.isEnabled) else {
                self.finish("检测到不属于本扩展的过滤配置，已停止操作。")
                return
            }
            handle(manager)
        }
    }

    @objc private func check() {
        withOwnedFilter { manager in
            let state = manager.isEnabled ? "系统配置已启用，实际拦截仍需验收。" : "系统过滤配置未启用。"
            self.finish(state + (self.store.permits() ? "当前出口核验有效。" : "当前无有效放行记录。"))
        }
    }

    @objc private func activate() {
        guard store.permits() else { finish("请等待新版 NetGuard 完成出口核验，未请求启用。"); return }
        guard confirm("申请启用 Claude 新连接保护？", detail: "系统将请求批准扩展和网络过滤。仅在隔离测试机上使用。") else { return }
        withOwnedFilter { _ in self.submit(enable: true) }
    }

    @objc private func remove() {
        guard confirm("移除本应用的过滤配置和扩展？", detail: "现有 NetGuard 防火墙和代理设置会保留。") else { return }
        withOwnedFilter { manager in
            if manager.providerConfiguration == nil { self.submit(enable: false); return }
            manager.removeFromPreferences { error in
                if let error { self.finish(error.localizedDescription); return }
                self.submit(enable: false)
            }
        }
    }

    private func submit(enable: Bool) {
        enabling = enable
        let id = FilterControl.providerID
        let request = enable ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: id, queue: .main)
                             : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: id, queue: .main)
        requestInFlight = request
        request.delegate = self
        status.stringValue = "正在等待系统处理…"
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        status.stringValue = "等待系统批准。请查看 macOS 的扩展授权提示。"
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel  // No implicit updates or downgrades in this preview.
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        finish(error.localizedDescription)
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard request === requestInFlight else { return }
        guard result == .completed else { finish("系统要求重启。重启后请重新检查配置。"); return }
        guard enabling else { finish("已移除本应用的过滤配置和扩展。"); return }
        withOwnedFilter { manager in
            guard self.store.permits() else { self.finish("扩展已注册，出口核验已失效，未写入过滤配置。"); return }
            if manager.isEnabled { self.check(); return }
            manager.providerConfiguration = FilterControl.makeConfig()
            manager.localizedDescription = "NetGuard · Claude 新连接保护"
            manager.grade = .firewall
            manager.isEnabled = true
            manager.saveToPreferences { error in
                if let error { self.finish("扩展已注册，保存失败。" + error.localizedDescription); return }
                self.check()
            }
        }
    }
}
#endif
