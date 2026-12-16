import Foundation

/// Gathers the same information as collect_avid_logs.command, but straight into memory
/// (nothing is written to disk). Section headers match what rules.json expects.
public struct Collector {
    public init() {}

    static let maxBytes = 20_000_000
    static let securityWords = "sentinel|crowdstrike|falcon|defender|carbonblack|cylance|sophos|jamf|zscaler|mdatp|endpoint"

    /// Collect everything. This is slow (several seconds) - call it off the main thread.
    public func collect(videoPath: String?) -> LogBundle {
        var bundle: LogBundle = [:]
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser

        // 1. Avid log folders (newest 40 files per folder, so we don't read years of history)
        for (label, dir) in [("user_Avid", home.appendingPathComponent("Library/Logs/Avid")),
                             ("system_Avid", URL(fileURLWithPath: "/Library/Logs/Avid"))] {
            for file in newestFiles(in: dir, limit: 40) {
                bundle["logs/\(label)/\(file.lastPathComponent)"] = readText(file)
            }
        }

        // 2. Crash reports mentioning Avid / Pro Tools / VideoEngine
        let words = ["avid", "pro tools", "pro_tools", "protools", "videoengine"]
        for dir in [home.appendingPathComponent("Library/Logs/DiagnosticReports"),
                    URL(fileURLWithPath: "/Library/Logs/DiagnosticReports")] {
            let names = (try? fm.contentsOfDirectory(atPath: dir.path)) ?? []
            for name in names where words.contains(where: { name.lowercased().contains($0) }) {
                bundle["crashes/\(name)"] = readText(dir.appendingPathComponent(name))
            }
        }

        // 3. Unified log, last hour (system-level events Avid's own logs never show)
        bundle["unified_log_avid_1h.txt"] = Self.run("/usr/bin/log", [
            "show", "--last", "1h", "--style", "compact", "--predicate",
            "process CONTAINS[c] \"Avid\" OR process CONTAINS[c] \"Pro Tools\" OR process CONTAINS[c] \"VideoEngine\" OR eventMessage CONTAINS[c] \"Avid\""])

        // 4. System info. The "=== headers ===" are what rules.json patterns look for.
        var info = "=== Collected: \(Date()) ===\n"
        info += "\n=== macOS ===\n" + Self.run("/usr/bin/sw_vers", [])
        info += "\n=== Disk space ===\n" + Self.run("/bin/df", ["-h"])
        info += "\n=== Mounted volumes ===\n" + Self.run("/sbin/mount", [])
        info += "\n=== Recent installs/updates (did IT's update land here?) ===\n"
            + String(Self.run("/usr/sbin/system_profiler", ["SPInstallHistoryDataType"]).suffix(20_000))
        info += "\n=== System/driver extensions ===\n" + Self.run("/usr/bin/systemextensionsctl", ["list"])
        info += "\n=== Security / management tools running ===\n"
            + Self.run("/bin/ps", ["aux"]).split(separator: "\n")
                .filter { $0.range(of: Self.securityWords, options: [.regularExpression, .caseInsensitive]) != nil }
                .joined(separator: "\n") + "\n"

        // 5. Optional: check the video file (which drive, how fast)
        if let path = videoPath {
            info += "\n=== Video file: \(path) ===\n"
            info += Self.run("/bin/ls", ["-lO", path])
            info += "\n--- Which volume is it on? (a server-style path means network storage) ---\n"
            let df = Self.run("/bin/df", ["-h", path])
            info += df
            // Find this volume's line in `mount` output (the device is the 1st word of df's 2nd line)
            if let device = df.split(separator: "\n").dropFirst().first?.split(separator: " ").first {
                info += Self.run("/sbin/mount", []).split(separator: "\n")
                    .filter { $0.hasPrefix(String(device)) }.joined(separator: "\n") + "\n"
            }
            info += "\n--- Quick read-speed test (reads up to 500 MB) ---\n"
            info += Self.run("/bin/dd", ["if=\(path)", "of=/dev/null", "bs=1m", "count=500"])
        }
        bundle["System_Info.txt"] = info
        return bundle
    }

    // MARK: helpers

    /// Newest regular files in a folder (recursive).
    private func newestFiles(in dir: URL, limit: Int) -> [URL] {
        let keys: [URLResourceKey] = [.isRegularFileKey, .contentModificationDateKey]
        guard let walker = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: keys) else { return [] }
        var files: [(url: URL, date: Date)] = []
        for case let url as URL in walker {
            let v = try? url.resourceValues(forKeys: Set(keys))
            if v?.isRegularFile == true { files.append((url, v?.contentModificationDate ?? .distantPast)) }
        }
        return files.sorted { $0.date > $1.date }.prefix(limit).map { $0.url }
    }

    /// Read a file as text (lossy UTF-8), capped in size.
    private func readText(_ url: URL) -> String {
        guard let h = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? h.close() }
        let data = (try? h.read(upToCount: Self.maxBytes)) ?? Data()
        return String(decoding: data, as: UTF8.self)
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
