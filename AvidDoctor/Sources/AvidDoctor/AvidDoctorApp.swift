import SwiftUI
import AppKit
import AvidDoctorCore

/// Holds what the screen shows. @MainActor = only touched on the main (UI) thread.
@MainActor
final class DoctorModel: ObservableObject {
    @Published var findings: [Finding] = []
    @Published var scanning = false
    @Published var lastScan: Date?
    @Published var videoPath: String?

    // Grafana Cloud settings (the token itself lives in the Keychain, not here)
    @Published var grafana = GrafanaSettings.load()
    @Published var tokenInput = ""            // what the user is typing; cleared once saved
    @Published var grafanaStatus = ""

    /// The menu bar icon follows the worst finding.
    var symbol: String {
        if scanning { return "arrow.triangle.2.circlepath" }
        guard lastScan != nil else { return "waveform.badge.magnifyingglass" }
        if findings.contains(where: { $0.severity == "high" }) { return "xmark.octagon.fill" }
        if findings.contains(where: { $0.severity == "medium" }) { return "exclamationmark.triangle.fill" }
        return "checkmark.circle.fill"
    }

    /// Collect logs and run the rules on a background thread, then update the screen.
    func scan() {
        guard !scanning else { return }
        scanning = true
        let path = videoPath
        Task {
            let result = await Task.detached { () -> [Finding] in
                Engine.diagnose(bundle: Collector().collect(videoPath: path))
            }.value
            findings = result
            lastScan = Date()
            scanning = false
            if grafana.autoPush { sendToGrafana(test: false) }   // push results automatically if enabled
        }
    }

    /// Save settings; the token goes to the Keychain.
    func saveGrafana() {
        grafana.save()
        if !tokenInput.isEmpty {
            grafanaStatus = Keychain.save(tokenInput) ? "Saved." : "Could not save the token to the Keychain."
            tokenInput = ""
        } else {
            grafanaStatus = "Saved."
        }
    }

    /// Send the current findings (or just a test ping) to Grafana Cloud.
    func sendToGrafana(test: Bool) {
        let settings = grafana
        let items = test ? [] : findings
        grafanaStatus = "Sending…"
        Task {
            do {
                try await LokiPusher.push(findings: items, settings: settings, token: Keychain.load(), isTest: test)
                grafanaStatus = "Sent at \(Date().formatted(date: .omitted, time: .shortened))."
            } catch {
                grafanaStatus = "Failed: \(error.localizedDescription)"
            }
        }
    }

    /// Let the user pick the video file so we can check its drive and read speed.
    func chooseVideo() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.message = "Pick the video file used in the Pro Tools session"
        if panel.runModal() == .OK { videoPath = panel.url?.path }
    }

    func copyReport() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(Engine.report(findings), forType: .string)
    }
}

@main
struct AvidDoctorApp: App {
    @StateObject private var model = DoctorModel()

    init() {
        // .accessory = menu bar only, no Dock icon
        NSApplication.shared.setActivationPolicy(.accessory)
    }

    var body: some Scene {
        MenuBarExtra("Avid Doctor", systemImage: model.symbol) {
            ContentView(model: model)
        }
        .menuBarExtraStyle(.window)       // a popover window instead of a plain menu
    }
}
