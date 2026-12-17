import Foundation

// MARK: - "Proof I can see your logs"

/// One line in the app's "What I read" panel.
public struct SourceReport: Identifiable, Sendable {
    public enum Status: Sendable {
        case ok             // found and read
        case empty          // looked, but nothing there
        case missing        // folder doesn't exist on this Mac
        case noPermission   // macOS blocked access (needs Full Disk Access)
    }
    public let id = UUID()
    public let name: String         // e.g. "Pro Tools session traces"
    public let path: String         // where it was found / searched
    public let status: Status
    public let detail: String       // e.g. "3 files, newest 2 hours ago"
    public let sample: String?      // last line of the newest file = visible proof it was really read
}

public struct CollectionResult: Sendable {
    public let bundle: LogBundle
    public let sources: [SourceReport]
}

// MARK: - Collector

/// Gathers the same information as collect_avid_logs.command, but straight into memory
/// (nothing is written to disk). Section headers match what rules.json expects.
public struct Collector {
    public init() {}

    static let maxBytes = 20_000_000
    static let bigFile = 3_500_000        // files bigger than this are trimmed...
    static let headBytes = 50_000         // ...keep the start (version info)
    static let tailBytes = 3_000_000      // ...and the end (recent events)
    static let securityWords = "sentinel|crowdstrike|falcon|defender|carbonblack|cylance|sophos|jamf|zscaler|mdatp|endpoint"
    static let fullDiskHint = "macOS blocked access. Give this app Full Disk Access: System Settings > Privacy & Security > Full Disk Access."

    enum Kind: Hashable { case traces, appMan, other }

    /// Collect everything. This is slow (several seconds) - call it off the main thread.
    public func collect(videoPath: String?) -> CollectionResult {
        var bundle: LogBundle = [:]
        var sources: [SourceReport] = []
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser

        // ---- 1. Walk the folders where Avid keeps logs, picking out files by NAME pattern
        let roots = [home.appendingPathComponent("Library/Logs"),
                     home.appendingPathComponent("Library/Application Support/Avid"),
                     URL(fileURLWithPath: "/Library/Logs"),
                     URL(fileURLWithPath: "/Library/Application Support/Avid")]
        var denied: [String] = []
        var byKind: [Kind: [(url: URL, date: Date)]] = [:]
        let keys: [URLResourceKey] = [.isRegularFileKey, .contentModificationDateKey]

        for root in roots {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: root.path, isDirectory: &isDir), isDir.boolValue else {
                sources.append(SourceReport(name: "Search folder", path: Self.pretty(root), status: .missing,
                                            detail: "Doesn't exist on this Mac (normal for some folders).", sample: nil))
                continue
            }
            guard let walker = fm.enumerator(at: root, includingPropertiesForKeys: keys,
                                             options: [.skipsHiddenFiles],
                                             errorHandler: { url, _ in denied.append(url.path); return true }) else { continue }
            for case let url as URL in walker {
                if walker.level > 6 { walker.skipDescendants(); continue }   // don't dig forever
                guard let kind = Self.classify(url) else { continue }
                let v = try? url.resourceValues(forKeys: Set(keys))
                guard v?.isRegularFile == true else { continue }
                byKind[kind, default: []].append((url, v?.contentModificationDate ?? .distantPast))
            }
        }
        for path in Set(denied).sorted().prefix(5) {
            sources.append(SourceReport(name: "Blocked folder", path: (path as NSString).abbreviatingWithTildeInPath,
                                        status: .noPermission, detail: Self.fullDiskHint, sample: nil))
        }

        // ---- 2. Read the newest few of each kind (trimmed if huge)
        let plan: [(Kind, String, String, Int)] = [
            (.traces, "Pro Tools session traces", "logs/pro_tools_traces", 12),
            (.appMan, "Avid Link / Application Manager logs", "logs/avid_link", 6),
            (.other,  "Other Avid logs", "logs/other_Avid", 30),
        ]
        var seen = Set<String>()
        for (kind, label, prefix, limit) in plan {
            let files = (byKind[kind] ?? []).sorted { $0.date > $1.date }
                .filter { seen.insert($0.url.path).inserted }.prefix(limit)
            var newestText: String?
            for (i, f) in files.enumerated() {
                let text = readTrimmed(f.url)
                bundle["\(prefix)/\(f.url.lastPathComponent)"] = text
                if i == 0 { newestText = text }
            }
            if let newest = files.first {
                sources.append(SourceReport(
                    name: label, path: Self.pretty(newest.url.deletingLastPathComponent()), status: .ok,
                    detail: "\(files.count) file(s), newest \(Self.ago(newest.date)): \(newest.url.lastPathComponent)",
                    sample: Self.lastLine(newestText ?? "")))
            } else {
                sources.append(SourceReport(name: label, path: "(searched the folders above)", status: .empty,
                                            detail: "None found. If Pro Tools has run on this Mac, this app may not have permission to see them.",
                                            sample: nil))
            }
        }

        // ---- 3. Crash reports mentioning Avid / Pro Tools / VideoEngine
        let words = ["avid", "pro tools", "pro_tools", "protools", "videoengine"]
        var crashCount = 0, crashDirsReadable = 0
        for dir in [home.appendingPathComponent("Library/Logs/DiagnosticReports"),
                    URL(fileURLWithPath: "/Library/Logs/DiagnosticReports")] {
            guard let names = try? fm.contentsOfDirectory(atPath: dir.path) else { continue }
            crashDirsReadable += 1
            for name in names where words.contains(where: { name.lowercased().contains($0) }) {
                bundle["crashes/\(name)"] = readTrimmed(dir.appendingPathComponent(name))
                crashCount += 1
            }
        }
        sources.append(SourceReport(
            name: "Crash reports", path: "~/Library/Logs/DiagnosticReports",
            status: crashDirsReadable == 0 ? .noPermission : (crashCount > 0 ? .ok : .empty),
            detail: crashDirsReadable == 0 ? Self.fullDiskHint : "\(crashCount) Avid-related report(s) found.", sample: nil))

        // ---- 4. Unified log, last hour (system-level events Avid's own logs never show)
        let unified = Self.run("/usr/bin/log", [
            "show", "--last", "1h", "--style", "compact", "--predicate",
            // The NOT part stops this app from matching its own log lines ("AvidDoctor").
            "(process CONTAINS[c] \"Avid\" OR process CONTAINS[c] \"Pro Tools\" OR process CONTAINS[c] \"VideoEngine\" OR eventMessage CONTAINS[c] \"Avid\") AND NOT process CONTAINS[c] \"AvidDoctor\" AND NOT eventMessage CONTAINS[c] \"AvidDoctor\""])
        bundle["unified_log_avid_1h.txt"] = unified
        let entries = unified.split(whereSeparator: \.isNewline).filter {
            !$0.hasPrefix("Timestamp") && !$0.hasPrefix("Filtering") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        sources.append(SourceReport(
            name: "macOS system log (last hour)", path: "log show", status: entries.isEmpty ? .empty : .ok,
            detail: entries.isEmpty ? "No Avid entries in the last hour (normal if Pro Tools wasn't running)." : "\(entries.count) Avid-related entries.",
            sample: entries.last.map { String($0.prefix(110)) }))

        // ---- 5. System info. The "=== headers ===" are what rules.json patterns look for.
        let sw = Self.run("/usr/bin/sw_vers", [])
        var info = "=== Collected: \(Date()) ===\n"
        info += "\n=== macOS ===\n" + sw
        info += "\n=== Disk space ===\n" + Self.run("/bin/df", ["-h"])
        info += "\n=== Mounted volumes ===\n" + Self.run("/sbin/mount", [])
        info += "\n=== Recent installs/updates (did IT's update land here?) ===\n"
            + String(Self.run("/usr/sbin/system_profiler", ["SPInstallHistoryDataType"]).suffix(20_000))
        info += "\n=== System/driver extensions ===\n" + Self.run("/usr/bin/systemextensionsctl", ["list"])
        info += "\n=== Security / management tools running ===\n"
            + Self.run("/bin/ps", ["aux"]).split(separator: "\n")
                .filter { $0.range(of: Self.securityWords, options: [.regularExpression, .caseInsensitive]) != nil }
                .joined(separator: "\n") + "\n"

        // ---- 6. Optional: check the video file (which drive, how fast)
        if let path = videoPath {
            info += "\n=== Video file: \(path) ===\n"
            info += Self.run("/bin/ls", ["-lO", path])
            info += "\n--- Which volume is it on? (a server-style path means network storage) ---\n"
            let df = Self.run("/bin/df", ["-h", path])
            info += df
            if let device = df.split(separator: "\n").dropFirst().first?.split(separator: " ").first {
                info += Self.run("/sbin/mount", []).split(separator: "\n")
                    .filter { $0.hasPrefix(String(device)) }.joined(separator: "\n") + "\n"
            }
            info += "\n--- Quick read-speed test (reads up to 500 MB) ---\n"
            info += Self.run("/bin/dd", ["if=\(path)", "of=/dev/null", "bs=1m", "count=500"])
        }
        bundle["System_Info.txt"] = info
        let macLine = sw.split(separator: "\n").first { $0.hasPrefix("ProductVersion") }
        sources.append(SourceReport(name: "System info", path: "sw_vers, df, mount, ps…", status: .ok,
                                    detail: "Collected.", sample: macLine.map { String($0) }))

        return CollectionResult(bundle: bundle, sources: sources)
    }

    // MARK: helpers

    /// Which kind of Avid log is this file? (nil = not interesting)
    static func classify(_ url: URL) -> Kind? {
        let n = url.lastPathComponent
        if n.range(of: #"^Pro_Tools_\d{4}_\d\d_\d\d_[\d_]+\.txt$"#, options: .regularExpression) != nil { return .traces }
        // Real names look like "16 Dec 2026 18-42-03.log" (spaces), so accept spaces or underscores.
        if n.range(of: #"^\d+[ _][A-Za-z]{3}[ _]\d{4}[ _][\d-]+\.log$"#, options: .regularExpression) != nil { return .appMan }
        if url.path.contains("/Logs/Avid/") { return .other }
        return nil
    }

    /// Read a file as text. Huge files keep the first 50 KB and the last 3 MB.
    private func readTrimmed(_ url: URL) -> String {
        guard let h = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? h.close() }
        let size = Int((try? h.seekToEnd()) ?? 0)
        try? h.seek(toOffset: 0)
        if size <= Self.bigFile {
            return String(decoding: (try? h.read(upToCount: Self.maxBytes)) ?? Data(), as: UTF8.self)
        }
        let head = (try? h.read(upToCount: Self.headBytes)) ?? Data()
        try? h.seek(toOffset: UInt64(size - Self.tailBytes))
        let tail = (try? h.read(upToCount: Self.tailBytes)) ?? Data()
        return String(decoding: head, as: UTF8.self) + "\n[... middle of large file removed ...]\n" + String(decoding: tail, as: UTF8.self)
    }

    static func pretty(_ url: URL) -> String { (url.path as NSString).abbreviatingWithTildeInPath }

    static func ago(_ date: Date) -> String {
        RelativeDateTimeFormatter().localizedString(for: date, relativeTo: Date())
    }

    static func lastLine(_ text: String) -> String? {
        text.split(whereSeparator: \.isNewline)
            .last { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            .map { String($0.prefix(110)) }
    }

    /// Run a command and return its output (stdout + stderr together).
    static func run(_ path: String, _ args: [String]) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return "(could not run \(path))\n" }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()   // read BEFORE waiting, or big output hangs
        p.waitUntilExit()
        return String(decoding: data.prefix(maxBytes), as: UTF8.self)
    }
}
