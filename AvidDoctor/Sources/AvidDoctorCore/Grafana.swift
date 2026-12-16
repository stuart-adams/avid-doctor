import Foundation
import Security

// Sends findings to Grafana Cloud Loki (Grafana's log database).
// Loki's "push" API is just: POST some JSON over HTTPS with a username + token.

// MARK: - Settings

/// Non-secret settings (saved in UserDefaults). The TOKEN is a secret, so it goes in the Keychain instead.
public struct GrafanaSettings: Equatable, Sendable {
    public var baseURL = ""            // e.g. https://logs-prod-012.grafana.net
    public var userID = ""             // Loki "User" number from your Grafana stack page
    public var autoPush = false        // send automatically after every scan
    public var includeEvidence = false // log snippets can contain file paths/usernames, so OFF by default

    public init() {}

    public static func load() -> GrafanaSettings {
        let d = UserDefaults.standard
        var s = GrafanaSettings()
        s.baseURL = d.string(forKey: "grafana.baseURL") ?? ""
        s.userID = d.string(forKey: "grafana.userID") ?? ""
        s.autoPush = d.bool(forKey: "grafana.autoPush")
        s.includeEvidence = d.bool(forKey: "grafana.includeEvidence")
        return s
    }

    public func save() {
        let d = UserDefaults.standard
        d.set(baseURL, forKey: "grafana.baseURL")
        d.set(userID, forKey: "grafana.userID")
        d.set(autoPush, forKey: "grafana.autoPush")
        d.set(includeEvidence, forKey: "grafana.includeEvidence")
    }
}

// MARK: - Keychain (macOS's built-in secret storage)

public enum Keychain {
    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "AvidDoctor.GrafanaToken",
         kSecAttrAccount as String: "grafana"]
    }

    @discardableResult
    public static func save(_ token: String) -> Bool {
        SecItemDelete(query as CFDictionary)                  // replace any old token
        var add = query
        add[kSecValueData as String] = Data(token.utf8)
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    public static func load() -> String? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

// MARK: - Loki push

public enum PushError: LocalizedError {
    case badURL, noToken, noUser
    case http(Int, String)

    public var errorDescription: String? {
        switch self {
        case .badURL:  return "The URL must start with https:// (copy it from your Grafana Cloud Loki details)."
        case .noToken: return "No token saved yet."
        case .noUser:  return "Enter the Loki User ID (a number)."
        case .http(401, _), .http(403, _): return "Grafana rejected the User ID or token (needs logs:write permission)."
        case .http(404, _): return "Grafana didn't recognise that URL - check it matches your Loki URL."
        case .http(429, _): return "Grafana says slow down (rate limit). Try again in a minute."
        case .http(let code, let body): return "Grafana returned HTTP \(code): \(body.prefix(120))"
        }
    }
}

public enum LokiPusher {
    /// Accepts "https://logs-prod-012.grafana.net" and adds the push path. https only: the token is sent here.
    public static func endpoint(from base: String) -> URL? {
        var s = base.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasSuffix("/") { s.removeLast() }
        if !s.hasSuffix("/loki/api/v1/push") { s += "/loki/api/v1/push" }
        guard let url = URL(string: s), url.scheme == "https", url.host != nil else { return nil }
        return url
    }

    /// Build the JSON Loki expects. One "stream" per finding (labels identify it), plus one
    /// "scan_complete" stream so dashboards can tell "scan ran, all clear" from "no scan happened".
    /// Labels are kept few and fixed on purpose: Loki gets slow with many label values.
    public static func payload(findings: [Finding], host: String, includeEvidence: Bool,
                               isTest: Bool = false, at date: Date = Date()) -> Data {
        // Loki wants a timestamp in NANOSECONDS, as a string.
        let ts = String(Int64(date.timeIntervalSince1970 * 1_000_000_000))

        func line(_ dict: [String: Any]) -> String {
            let d = (try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])) ?? Data()
            return String(decoding: d, as: UTF8.self)
        }

        var streams: [[String: Any]] = findings.map { f in
            var body: [String: Any] = ["title": f.title, "what": f.what, "verified": f.verified]
            if includeEvidence { body["evidence"] = f.evidence }
            return ["stream": ["app": "avid_doctor", "host": host, "severity": f.severity, "finding_id": f.id],
                    "values": [[ts, line(body)]]]
        }
        let high = findings.filter { $0.severity == "high" }.count
        streams.append(["stream": ["app": "avid_doctor", "host": host, "severity": "info", "finding_id": "scan_complete"],
                        "values": [[ts, line(["findings": findings.count, "high": high, "test": isTest])]]])

        return (try? JSONSerialization.data(withJSONObject: ["streams": streams], options: [.sortedKeys])) ?? Data()
    }

    /// Send to Grafana. Throws PushError with a plain-language message if it fails.
    public static func push(findings: [Finding], settings: GrafanaSettings, token: String?,
                            isTest: Bool = false) async throws {
        guard let url = endpoint(from: settings.baseURL) else { throw PushError.badURL }
        guard !settings.userID.isEmpty else { throw PushError.noUser }
        guard let token, !token.isEmpty else { throw PushError.noToken }

        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        // "Basic" login = base64("userID:token")
        let login = Data("\(settings.userID):\(token)".utf8).base64EncodedString()
        req.setValue("Basic \(login)", forHTTPHeaderField: "Authorization")
        req.httpBody = payload(findings: findings, host: ProcessInfo.processInfo.hostName,
                               includeEvidence: settings.includeEvidence, isTest: isTest)

        let (data, response) = try await URLSession.shared.data(for: req)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(code) else {            // Loki answers 204 (empty) on success
            throw PushError.http(code, String(decoding: data, as: UTF8.self))
        }
    }
}
