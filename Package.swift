// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NetworkISPR",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "NetworkISPRCore", targets: ["NetworkISPRCore"]),
        .executable(name: "NetworkISPR", targets: ["NetworkISPRApp"]),
        .executable(name: "NetworkISPRHelper", targets: ["NetworkISPRHelper"]),
        .executable(name: "NetworkISPRMCP", targets: ["NetworkISPRMCP"])
    ],
    targets: [
        .systemLibrary(name: "CPcap", path: "Sources/CPcap"),
        .target(name: "NetworkISPRCore", dependencies: ["CPcap"], path: "Sources/Core", resources: [.process("Resources")]),
        .executableTarget(name: "NetworkISPRApp", dependencies: ["NetworkISPRCore"], path: "Sources/App"),
        .executableTarget(name: "NetworkISPRHelper", dependencies: ["NetworkISPRCore"], path: "Sources/Helper"),
        .executableTarget(name: "NetworkISPRMCP", dependencies: ["NetworkISPRCore"], path: "Sources/MCP"),
        .testTarget(name: "NetworkISPRCoreTests", dependencies: ["NetworkISPRCore", "CPcap"], path: "Tests/Unit")
    ]
)
