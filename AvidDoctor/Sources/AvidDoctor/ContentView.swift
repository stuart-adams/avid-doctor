import SwiftUI
import AvidDoctorCore

/// The popover that opens from the menu bar icon.
struct ContentView: View {
    @ObservedObject var model: DoctorModel
    @State private var showSources = false     // proof panel starts collapsed; the plain-language story comes first

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Avid Doctor").font(.headline)

            // Headline in plain language
            Text(headline).font(.subheadline).foregroundStyle(.secondary)

            // "What's going on": plain-language facts from the logs, shown even when no problem is found
            if !model.narrative.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Text("What's going on").font(.system(size: 12, weight: .semibold))
                    ForEach(model.narrative, id: \.self) { line in
                        Text("• " + line).font(.caption).fixedSize(horizontal: false, vertical: true)
                    }
                    if !model.findings.isEmpty {
                        Divider()
                        Text(Engine.summary(model.findings)).font(.caption).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
            }

            // Findings list (scrolls if long)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(model.findings) { FindingRow(finding: $0) }
                }
            }
            .frame(maxHeight: 360)

            // Proof the app really sees the logs (and a loud warning when it can't)
            if model.blind {
                Text("⚠️ I can't see Pro Tools' own log, so a clean result means nothing. Check the list below (this app may need Full Disk Access).")
                    .font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if !model.sources.isEmpty {
                DisclosureGroup("What I read (\(model.sources.filter { $0.status == .ok }.count) of \(model.sources.count) sources)",
                                isExpanded: $showSources) {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(model.sources) { SourceRow(source: $0) }
                    }
                    .padding(.top, 4)
                }
            }

            Divider()

            // Optional video file check
            HStack {
                Button("Check a video file…") { model.chooseVideo() }
                if let p = model.videoPath {
                    Text((p as NSString).lastPathComponent)
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }

            // Grafana Cloud settings (collapsed by default)
            DisclosureGroup("Grafana Cloud") {
                VStack(alignment: .leading, spacing: 6) {
                    TextField("Loki URL (https://logs-prod-….grafana.net)", text: $model.grafana.baseURL)
                    TextField("Loki User ID (number)", text: $model.grafana.userID)
                    SecureField("API token (saved to Keychain)", text: $model.tokenInput)
                    Toggle("Send automatically after each scan", isOn: $model.grafana.autoPush)
                    Toggle("Include log snippets (may contain file paths)", isOn: $model.grafana.includeEvidence)
                    HStack {
                        Button("Save") { model.saveGrafana() }
                        Button("Send test") { model.saveGrafana(); model.sendToGrafana(test: true) }
                        Button("Send findings") { model.sendToGrafana(test: false) }
                            .disabled(model.findings.isEmpty)
                    }
                    if !model.grafanaStatus.isEmpty {
                        Text(model.grafanaStatus).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .textFieldStyle(.roundedBorder)
                .font(.caption)
                .padding(.top, 4)
            }

            HStack {
                Button(model.scanning ? "Scanning…" : "Scan now") { model.scan() }
                    .disabled(model.scanning)
                    .keyboardShortcut(.defaultAction)
                Button("Copy report") { model.copyReport() }
                    .disabled(model.findings.isEmpty)
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 400)
    }

    private var headline: String {
        if model.scanning { return "Reading logs… this can take 10–30 seconds." }
        guard let when = model.lastScan else { return "Press “Scan now” right after the error happens." }
        let time = when.formatted(date: .omitted, time: .shortened)
        if model.findings.isEmpty { return "No known problem pattern matched (\(time)). Here's what the logs show:" }
        return "\(model.findings.count) possible cause(s) found at \(time), most serious first."
    }
}

/// One finding: title + What / Why / Try.
struct FindingRow: View {
    let finding: Finding

    private var color: Color {
        switch finding.severity {
        case "high": return .red
        case "medium": return .orange
        default: return .gray
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Circle().fill(color).frame(width: 9, height: 9)
                Text(finding.title).font(.system(size: 13, weight: .semibold))
            }
            Text(finding.what).font(.caption)
            Text("Why: \(finding.why)").font(.caption).foregroundStyle(.secondary)
            Text("Try: \(finding.fix)").font(.caption)
            if !finding.verified {
                Text("Unconfirmed rule (a guess until checked against real logs)")
                    .font(.caption2).foregroundStyle(.tertiary)
            }
        }
        .fixedSize(horizontal: false, vertical: true)   // lets text wrap instead of cutting off
    }
}

/// One line of "What I read": a status icon, what/where, and the last line of the newest file as proof.
struct SourceRow: View {
    let source: SourceReport

    private var icon: (name: String, color: Color) {
        switch source.status {
        case .ok: return ("checkmark.circle.fill", .green)
        case .empty: return ("circle.dashed", .gray)
        case .missing: return ("questionmark.circle", .gray)
        case .noPermission: return ("lock.fill", .red)
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Image(systemName: icon.name).foregroundStyle(icon.color).font(.caption)
            VStack(alignment: .leading, spacing: 1) {
                Text(source.name).font(.system(size: 11, weight: .semibold))
                Text(source.path).font(.caption2).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Text(source.detail).font(.caption2)
                if let sample = source.sample {
                    Text("last line: \(sample)").font(.caption2).foregroundStyle(.tertiary).lineLimit(2)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}
