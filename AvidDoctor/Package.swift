// swift-tools-version: 5.9
// Swift Package = a project you can build from Terminal with no Xcode project file.
import PackageDescription

let package = Package(
    name: "AvidDoctor",
    platforms: [.macOS(.v13)],            // MenuBarExtra needs macOS 13+
    targets: [
        // "Core" = the brains (rules engine + log collector). No UI, so it's easy to test.
        .target(
            name: "AvidDoctorCore",
            resources: [.process("Resources")]   // bundles rules.json inside the app
        ),
        // The menu bar app itself: a thin UI layer on top of Core.
        .executableTarget(name: "AvidDoctor", dependencies: ["AvidDoctorCore"]),
        .testTarget(name: "AvidDoctorCoreTests", dependencies: ["AvidDoctorCore"]),
    ]
)
