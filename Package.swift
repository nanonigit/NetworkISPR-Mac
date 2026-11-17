// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NetworkISPR",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "NetworkISPRCore", targets: ["NetworkISPRCore"]),
        .executable(name: "NetworkISPR", targets: ["NetworkISPRApp"])
    ],
    targets: [
        .systemLibrary(name: "CPcap", path: "Sources/CPcap"),
        .target(name: "NetworkISPRCore", dependencies: ["CPcap"], path: "Sources/Core", resources: [.process("Resources")]),
        .executableTarget(name: "NetworkISPRApp", dependencies: ["NetworkISPRCore"], path: "Sources/App"),
        .testTarget(name: "NetworkISPRCoreTests", dependencies: ["NetworkISPRCore", "CPcap"], path: "Tests/Unit")
    ]
)
