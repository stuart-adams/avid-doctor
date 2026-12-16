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
