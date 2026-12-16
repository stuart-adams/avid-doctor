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
}
