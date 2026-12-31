import SwiftUI
import Foundation

struct HealthSnapshot: Codable {
    let ok: Bool
    let version: String?
    let mode: String?
    let gateway_active: Bool?
    let active_connections: Int?
    let reload_count: Int?
}

@MainActor
final class KwikAPIModel: ObservableObject {
    @Published var apiURL: String = UserDefaults.standard.string(forKey: "kwik_api") ?? "http://127.0.0.1:10811"
    @Published var lang: String = UserDefaults.standard.string(forKey: "kwik_lang") ?? "zh"
    @Published var status: HealthSnapshot?
    @Published var lastError: String = ""

    func t(_ zh: String, _ en: String) -> String { lang == "zh" ? zh : en }

    func refresh() async {
        guard let url = URL(string: apiURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/health") else { return }
        do {
            let (data, _) = try await URLSession.shared.data(from: url)
            status = try JSONDecoder().decode(HealthSnapshot.self, from: data)
            lastError = ""
        } catch {
            status = nil
            lastError = error.localizedDescription
        }
    }

    func toggleGateway() async {
        let next = !(status?.gateway_active ?? false)
        guard let url = URL(string: apiURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/gateway") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["enabled": next])
        _ = try? await URLSession.shared.data(for: req)
        await refresh()
    }

    func reloadRules() async {
        guard let url = URL(string: apiURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/reload") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = Data("{}".utf8)
        _ = try? await URLSession.shared.data(for: req)
        await refresh()
    }
}

@main
struct KwikMenuBarApp: App {
    @StateObject private var model = KwikAPIModel()

    var body: some Scene {
        MenuBarExtra("Kwik", systemImage: "network") {
            VStack(alignment: .leading, spacing: 10) {
                Text(model.status?.ok == true
                     ? "\(model.t("已连接", "Connected")) · \(model.status?.version ?? "")"
                     : model.t("未连接到本地内核", "Disconnected from local core"))
                    .font(.headline)

                if let st = model.status {
                    Text("\(model.t("活跃连接", "Active")): \(st.active_connections ?? 0)  |  \(model.t("重载", "Reloads")): \(st.reload_count ?? 0)")
                        .font(.caption.monospacedDigit())
                    Button(st.gateway_active == true
                           ? model.t("关闭网关模式", "Disable Gateway Mode")
                           : model.t("开启网关模式", "Enable Gateway Mode")) {
                        Task { await model.toggleGateway() }
                    }
                    Button(model.t("热重载规则", "Reload Rules")) {
                        Task { await model.reloadRules() }
                    }
                } else if !model.lastError.isEmpty {
                    Text(model.lastError).font(.caption).foregroundColor(.secondary)
                }

                Divider()
                Button(model.t("刷新状态", "Refresh")) { Task { await model.refresh() } }
                Button(model.t("切换为 English", "Switch to 中文")) {
                    model.lang = model.lang == "zh" ? "en" : "zh"
                    UserDefaults.standard.set(model.lang, forKey: "kwik_lang")
                }
                Button(model.t("退出", "Quit")) { NSApplication.shared.terminate(nil) }
            }
            .padding(12)
            .frame(width: 260)
            .task { await model.refresh() }
        }
        .menuBarExtraStyle(.window)
    }
}
