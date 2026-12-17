import Foundation

// MARK: - Data shapes

/// One entry from rules.json (a known problem and how to spot it).
struct Rule: Codable {
    let id: String
    let title: String
    let severity: String        // "high" | "medium" | "low" | "info"
    let all: [String]?          // every regex must match somewhere
    let any: [String]?          // at least one regex must match
    let files: [String]?        // regexes tested against file NAMES
    let count: [CountCondition]?          // pattern must appear at least N times (loops)
    let files_lacking: FilesLacking?      // file name matches but its text lacks a pattern
    let what: String
    let why: String
    let fix: String
    let verified: Bool
}

struct CountCondition: Codable { let pattern: String; let at_least: Int }

struct FilesLacking: Codable {
    let name: String            // regex for the file NAME
    let text: String            // regex that must be ABSENT from the text
    let last_match: String?     // optional: show the last match of this regex as extra proof
}

struct RuleFile: Codable { let rules: [Rule] }

/// One problem the app found, ready to show on screen.
public struct Finding: Codable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let severity: String
    public let what: String
    public let why: String
    public let fix: String
    public let verified: Bool
    public let evidence: [String]
}

/// The collected logs: file name -> file text.
public typealias LogBundle = [String: String]

// MARK: - Engine (a Swift port of avid_doctor.py)

public enum Engine {
    static let minReadMBps = 150.0     // video read speed below this counts as "slow"

    public static func severityRank(_ s: String) -> Int {
        ["high": 0, "medium": 1, "low": 2, "info": 3][s] ?? 9
    }

    /// Load rules.json from inside the app bundle.
    static func loadRules() throws -> [Rule] {
        guard let url = Bundle.module.url(forResource: "rules", withExtension: "json") else {
            throw NSError(domain: "AvidDoctor", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "rules.json missing from app"])
        }
        return try JSONDecoder().decode(RuleFile.self, from: Data(contentsOf: url)).rules
    }

    /// Find the first file containing a regex. Returns (file name, the matching line).
    static func findFirst(_ pattern: String, in bundle: LogBundle) -> (file: String, line: String)? {
        // caseInsensitive + anchorsMatchLines = same as Python's re.IGNORECASE | re.MULTILINE
        guard let rx = try? NSRegularExpression(pattern: pattern,
                                                options: [.caseInsensitive, .anchorsMatchLines]) else { return nil }
        for (name, text) in bundle.sorted(by: { $0.key < $1.key }) {
            let ns = text as NSString
            guard let m = rx.firstMatch(in: text, options: [],
                                        range: NSRange(location: 0, length: ns.length)) else { continue }
            // Show the whole line where the match ENDS (usually the most informative one).
            let end = min(max(m.range.location + m.range.length - 1, m.range.location), max(ns.length - 1, 0))
            let line = ns.substring(with: ns.lineRange(for: NSRange(location: end, length: 0)))
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return (name, String(line.prefix(220)))
        }
        return nil
    }

    /// Count regex matches across all files; also returns the first file that had one.
    static func countMatches(_ pattern: String, in bundle: LogBundle) -> (Int, String?) {
        guard let rx = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive, .anchorsMatchLines]) else { return (0, nil) }
        var total = 0
        var first: String?
        for (name, text) in bundle.sorted(by: { $0.key < $1.key }) {
            let n = rx.numberOfMatches(in: text, options: [], range: NSRange(location: 0, length: (text as NSString).length))
            if n > 0 && first == nil { first = name }
            total += n
        }
        return (total, first)
    }

    /// Text of capture group 1 from the LAST match of a regex (nil if none).
    static func lastCapture(_ pattern: String, in text: String) -> String? {
        guard let rx = try? NSRegularExpression(pattern: pattern),
              let m = rx.matches(in: text, options: [], range: NSRange(location: 0, length: (text as NSString).length)).last,
              m.numberOfRanges > 1 else { return nil }
        return (text as NSString).substring(with: m.range(at: 1))
    }

    /// Does this rule fire? Returns the evidence lines, or nil if it doesn't.
    static func check(_ rule: Rule, in bundle: LogBundle) -> [String]? {
        var evidence: [String] = []

        for pattern in rule.all ?? [] {                       // every one must match
            guard let hit = findFirst(pattern, in: bundle) else { return nil }
            evidence.append("\(hit.file): \(hit.line)")
        }
        if let anyList = rule.any, !anyList.isEmpty {         // at least one must match
            let hits = anyList.compactMap { findFirst($0, in: bundle) }
            guard let first = hits.first else { return nil }
            evidence.append("\(first.file): \(first.line)")
        }
        for c in rule.count ?? [] {                           // pattern must repeat at least N times
            let (total, first) = countMatches(c.pattern, in: bundle)
            guard total >= c.at_least else { return nil }
            evidence.append("\(total) matches, first in \(first ?? "?")")
        }
        if let fl = rule.files_lacking {                      // e.g. a log with no clean-ending marker
            var bad: [String] = []
            for (name, text) in bundle.sorted(by: { $0.key < $1.key }) {
                guard name.range(of: fl.name, options: [.regularExpression, .caseInsensitive]) != nil,
                      text.range(of: fl.text, options: [.regularExpression, .caseInsensitive]) == nil else { continue }
                var line = name
                if let lm = fl.last_match, let last = lastCapture(lm, in: text) {
                    line += "  (last clock time in log: \(last))"
                }
                bad.append(line)
            }
            guard !bad.isEmpty else { return nil }
            evidence.append(contentsOf: bad.prefix(5))
        }
        if let fileList = rule.files, !fileList.isEmpty {     // a file NAME must match
            let names = bundle.keys.sorted().filter { name in
                fileList.contains { name.range(of: $0, options: [.regularExpression, .caseInsensitive]) != nil }
            }
            guard let first = names.first else { return nil }
            evidence.append("\(names.count) file(s), e.g. \(first)")
        }
        return evidence.isEmpty ? nil : evidence
    }

    /// Custom check: video read speed from the dd test line, e.g. "(2600000000 bytes/sec)".
    static func checkReadSpeed(in bundle: LogBundle) -> Finding? {
        let pattern = #"\((\d+) bytes/sec\)"#
        guard let hit = findFirst(pattern, in: bundle),
              let rx = try? NSRegularExpression(pattern: pattern),
              let m = rx.firstMatch(in: hit.line, options: [], range: NSRange(location: 0, length: (hit.line as NSString).length)),
              let bytes = Double((hit.line as NSString).substring(with: m.range(at: 1)))
        else { return nil }
        let mbps = bytes / 1_000_000
        if mbps >= minReadMBps { return nil }
        return Finding(id: "slow_video_read", title: "The video file reads slowly", severity: "high",
                       what: "The test read the video at only \(Int(mbps)) MB/s.",
                       why: "Video playback needs fast, steady reads. A slow drive or a busy scanner causes lag and engine stops.",
                       fix: "Move the video to the fastest local drive (internal SSD) and retest.",
                       verified: false, evidence: ["\(hit.file): \(hit.line)"])
    }

    /// Run every rule over the logs; most serious findings first.
    static func diagnose(bundle: LogBundle, rules: [Rule]) -> [Finding] {
        var findings: [Finding] = rules.compactMap { r in
            guard let ev = check(r, in: bundle) else { return nil }
            return Finding(id: r.id, title: r.title, severity: r.severity, what: r.what,
                           why: r.why, fix: r.fix, verified: r.verified, evidence: ev)
        }
        if let slow = checkReadSpeed(in: bundle) { findings.append(slow) }
        return findings.sorted { severityRank($0.severity) < severityRank($1.severity) }
    }

    /// Public entry point for the app: diagnose with the bundled rules.
    public static func diagnose(bundle: LogBundle) -> [Finding] {
        diagnose(bundle: bundle, rules: (try? loadRules()) ?? [])
    }

    /// "What's going on" in everyday words. Unlike `summary`, this does NOT need a problem to be found:
    /// it counts what is actually in the logs and describes it, one bullet per topic.
    public static func narrative(_ bundle: LogBundle) -> [String] {
        var out: [String] = []

        // --- Pro Tools sessions: how many, when was the last, did they end cleanly?
        let traces = bundle.filter { $0.key.hasPrefix("logs/pro_tools_traces/") }
        if traces.isEmpty {
            out.append("I couldn't find any Pro Tools session logs, so I can't say how Pro Tools has been behaving.")
        } else {
            let clean = traces.values.filter { $0.contains("DigiTrace Log Complete") }.count
            let bad = traces.count - clean
            var s = "Pro Tools: I read its last \(traces.count) sessions. \(clean) ended normally"
            s += bad == 0 ? "." : ", \(bad) did not (a crash, a force-quit, a power loss, or a session still open)."
            // The newest file name holds its start time, e.g. Pro_Tools_2026_12_03_22_49_26.txt
            if let newest = traces.keys.max(),
               let rx = try? NSRegularExpression(pattern: #"Pro_Tools_(\d{4})_(\d\d)_(\d\d)_(\d\d)_(\d\d)_(\d\d)"#),
               let m = rx.firstMatch(in: newest, range: NSRange(location: 0, length: (newest as NSString).length)) {
                let n = (1...6).map { Int((newest as NSString).substring(with: m.range(at: $0))) ?? 0 }
                let parts = DateComponents(year: n[0], month: n[1], day: n[2], hour: n[3], minute: n[4], second: n[5])
                if let d = Calendar.current.date(from: parts) {
                    s += " The most recent one started \(d.formatted(date: .abbreviated, time: .shortened))."
                }
            }
            out.append(s)
        }

        // --- Counting known trouble signs across ALL the logs
        let license = countMatches("missing PACE authorization", in: bundle).0
        let unmount = countMatches("Handle unmounting Volume", in: bundle).0
        if license > 0 { out.append("The iLok license went missing \(license) time(s), and Pro Tools warned it would close.") }
        if unmount > 0 { out.append("An external drive was unplugged or dropped out \(unmount) time(s) while Pro Tools was running.") }
        let audio = countMatches("HL domain performance error", in: bundle).0
        if audio > 0 { out.append("macOS reported the audio engine falling behind \(audio) time(s). The Mac was struggling to keep up.") }
        let loop = countMatches("failed to generate prod def", in: bundle).0
        if loop > 0 { out.append("Avid Link tried a software update check and failed \(loop) times. It keeps retrying.") }
        else { out.append("Avid Link looks quiet: no repeated failures.") }
        let ave = countMatches("-22004|Video Engine stopped unexpectedly", in: bundle).0
        out.append(ave > 0 ? "The video engine error (-22004) appears \(ave) time(s) in these logs."
                           : "The video engine error (-22004) does not appear in any log I read. It may have happened before these logs, or not been recorded.")

        // --- This Mac: crashes, security software, disk space
        let crashes = bundle.keys.filter { $0.hasPrefix("crashes/") }.count
        out.append(crashes == 0 ? "No macOS crash reports for Avid software." : "macOS saved \(crashes) crash report(s) for Avid software.")

        if let info = bundle["System_Info.txt"] {
            // Security tools: take the text under that header and pick out known product names
            if let r = info.range(of: "=== Security / management tools running ===") {
                let rest = info[r.upperBound...]
                let block = rest.components(separatedBy: "\n===").first ?? ""
                if let rx = try? NSRegularExpression(pattern: Collector.securityWords, options: .caseInsensitive) {
                    let ns = block as NSString
                    let names = Set(rx.matches(in: block, range: NSRange(location: 0, length: ns.length))
                        .map { ns.substring(with: $0.range).lowercased() })
                    if !names.isEmpty { out.append("Security/management software is running on this Mac: \(names.sorted().joined(separator: ", ")).") }
                }
            }
            // Disk space: the % on the line for the main data volume
            if let line = info.components(separatedBy: "\n").first(where: { $0.contains("/System/Volumes/Data") }),
               let pct = line.range(of: #"\d+%"#, options: .regularExpression) {
                out.append("The Mac's main drive is \(line[pct]) full.")
            }
        }
        return out
    }

    /// A short "story" in everyday words that ties the findings together.
    /// It looks at WHICH findings fired (by id) and writes one sentence per theme.
    public static func summary(_ findings: [Finding]) -> String {
        if findings.isEmpty { return "" }
        let ids = Set(findings.map { $0.id })      // a Set makes "is this id present?" quick
        var lines: [String] = []

        // Theme 1: Pro Tools itself quit unexpectedly
        if ids.contains("pt_ended_abnormally") {
            lines.append("Pro Tools closed unexpectedly (crash, force-quit or power loss) at least once.")
        }
        // Theme 2: USB trouble (the iLok and a drive vanishing together is the strongest clue)
        if ids.contains("usb_dropout_pattern") {
            lines.append("Your iLok license and an external drive disappeared at the same moment. That usually means a USB port, hub or power-saving problem, not a faulty iLok or drive.")
        } else if ids.contains("lost_license") {
            lines.append("Pro Tools briefly lost its license. Check the iLok connection.")
        } else if ids.contains("drive_disconnected") {
            lines.append("A drive disconnected while Pro Tools was running.")
        }
        // Theme 3: video / storage
        if ids.contains("ave_stopped") {
            lines.append("The video engine stopped. That is a symptom, so the other items below are the likely causes.")
        }
        if ids.contains("network_storage") || ids.contains("slow_video_read") {
            lines.append("The video file is being read too slowly or from a network drive. Copy it to the Mac's internal drive.")
        }
        // Theme 4: IT / security software
        if ids.contains("security_agent_running") || ids.contains("security_agent_recent_install") {
            lines.append("Security software is active and may be scanning your video as it plays. Ask IT for exclusions.")
        }
        // Theme 5: general machine health
        if ids.contains("audio_overload") {
            lines.append("The audio engine missed its deadlines, so the computer was struggling to keep up.")
        }
        if ids.contains("avid_link_loop") {
            lines.append("Avid Link is stuck retrying a failed update all day, which keeps the Mac busy.")
        }
        if ids.contains("disk_nearly_full") {
            lines.append("The Mac's drive is almost full, which slows playback.")
        }
        return lines.joined(separator: "\n")
    }

    /// Plain-text report (used by the "Copy report" button).
    public static func report(_ findings: [Finding]) -> String {
        if findings.isEmpty { return "No known problem pattern found." }
        let story = "In plain English:\n" + summary(findings) + "\n\nDetails:\n\n"
        return story + findings.enumerated().map { i, f in
            var s = "\(i + 1). [\(f.severity.uppercased())] \(f.title)\n   What: \(f.what)\n   Why:  \(f.why)\n   Try:  \(f.fix)"
            for e in f.evidence { s += "\n   Proof: \(e)" }
            if !f.verified { s += "\n   (rule is still a guess, not yet confirmed against real logs)" }
            return s
        }.joined(separator: "\n\n")
    }
}
