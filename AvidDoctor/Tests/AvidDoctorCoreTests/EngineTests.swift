import XCTest
@testable import AvidDoctorCore

/// Mirrors the Python test: a "bad" set of logs should trigger the right rules.
final class EngineTests: XCTestCase {
    func testBadBundleFindsExpectedProblems() {
        let bundle: LogBundle = [
            "logs/ave.log": "12:00 Avid Video Engine stopped unexpectedly -22004",
            "crashes/Pro_Tools.ips": "crash",
            "System_Info.txt": """
            === Disk space ===
            /dev/disk3s5   460Gi  420Gi  30Gi    93%    1234 /System/Volumes/Data
            === Recent installs/updates (did IT's update land here?) ===
            Sentinel Agent:
            === Security / management tools running ===
            root 123 /Library/Sentinel/sentinel-agent
            --- Which volume is it on? (a server-style path means network storage) ---
            //u@srv/share  /Volumes/share (smbfs, nodev)
            524288000 bytes transferred in 4.2 secs (124830000 bytes/sec)
            """,
        ]
        let ids = Set(Engine.diagnose(bundle: bundle).map(\.id))
        for expected in ["ave_stopped", "network_storage", "disk_nearly_full",
                         "security_agent_running", "crash_report_present", "slow_video_read"] {
            XCTAssertTrue(ids.contains(expected), "missing \(expected)")
        }
    }

    func testCleanBundleFindsNothing() {
        XCTAssertTrue(Engine.diagnose(bundle: ["a.txt": "all quiet"]).isEmpty)
    }

    func testLocalVideoIsNotFlaggedAsNetwork() {
        let bundle: LogBundle = ["System_Info.txt":
            "--- Which volume is it on? (a server-style path means network storage) ---\n/dev/disk3s5 on / (apfs, local)"]
        XCTAssertFalse(Engine.diagnose(bundle: bundle).contains { $0.id == "network_storage" })
    }

    // MARK: Grafana payload

    func testEndpointAddsPathAndRequiresHTTPS() {
        XCTAssertEqual(LokiPusher.endpoint(from: "https://logs-prod-012.grafana.net/")?.absoluteString,
                       "https://logs-prod-012.grafana.net/loki/api/v1/push")
        XCTAssertNil(LokiPusher.endpoint(from: "http://logs.example.com"))   // never send a token over http
        XCTAssertNil(LokiPusher.endpoint(from: "not a url"))
    }

    func testPayloadShapeAndPrivacyDefault() throws {
        let findings = Engine.diagnose(bundle: ["a.log": "Avid Video Engine stopped unexpectedly -22004 /Users/jordan/x"])
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        let data = LokiPusher.payload(findings: findings, host: "mac1", includeEvidence: false, at: date)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let streams = try XCTUnwrap(json["streams"] as? [[String: Any]])
        XCTAssertEqual(streams.count, findings.count + 1)                    // one per finding + scan_complete
        let first = try XCTUnwrap(streams.first)
        let values = try XCTUnwrap(first["values"] as? [[String]])
        XCTAssertEqual(values[0][0], "1700000000000000000")                  // nanosecond timestamp
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("jordan"))  // evidence not sent by default
    }

    // MARK: Rules built from real Pro Tools / Avid Link logs

    func testSessionWithoutEndMarkerIsFlaggedButCleanOneIsNot() {
        let bundle: LogBundle = [
            "logs/pro_tools_traces/Pro_Tools_2026_07_28_08_32_58.txt": "start\nLocal wall clock:  7/28/2026 12:17:09\n",
            "logs/pro_tools_traces/Pro_Tools_2026_07_29_08_10_07.txt": "start\n *** DigiTrace Log Complete ***\n",
        ]
        let f = Engine.diagnose(bundle: bundle).first { $0.id == "pt_ended_abnormally" }
        XCTAssertNotNil(f)
        XCTAssertEqual(f?.evidence.count, 1)                        // only the crashed one
        XCTAssertTrue(f?.evidence.first?.contains("07_28") == true)
    }

    func testLicenseLossAndAudioOverload() {
        let bundle: LogBundle = ["a.txt": """
            Alert: Error, missing PACE authorization for "Pro Tools".
            HL domain performance error -9173, thread name: com.apple.audio.IOThread.client
            """]
        let ids = Set(Engine.diagnose(bundle: bundle).map(\.id))
        XCTAssertTrue(ids.contains("lost_license"))
        XCTAssertTrue(ids.contains("audio_overload"))
    }

    func testAvidLinkLoopNeedsManyRepeats() {
        let line = "debug,16-Dec-26 16:46:06,FNCMiddleware Thread,ParseUpdateInfo:: failed to generate prod def\n"
        XCTAssertFalse(Engine.diagnose(bundle: ["a.log": String(repeating: line, count: 5)]).contains { $0.id == "avid_link_loop" })
        XCTAssertTrue(Engine.diagnose(bundle: ["a.log": String(repeating: line, count: 150)]).contains { $0.id == "avid_link_loop" })
    }
}
