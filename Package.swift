// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NetworkISPR",
    platforms: [.macOS(.v14)],
    products: [.library(name: "NetworkISPRCore", targets: ["NetworkISPRCore"])],
    targets: [
        .target(name: "NetworkISPRCore", path: "Sources/Core"),
        .testTarget(name: "NetworkISPRCoreTests", dependencies: ["NetworkISPRCore"], path: "Tests/Unit")
    ]
)
