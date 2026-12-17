// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "RFBKit",
    platforms: [
        .iOS(.v18),
        .macOS(.v15),
    ],
    products: [
        .library(
            name: "RFBKit",
            targets: ["RFBKit"]
        ),
    ],
    targets: [
        .target(
            name: "RFBKit",
            path: "Sources/RFBKit",
            swiftSettings: [
                .unsafeFlags(["-O"], .when(configuration: .debug)),
            ]
        ),
        .testTarget(
            name: "RFBKitTests",
            dependencies: ["RFBKit"],
            path: "Tests/RFBKitTests"
        ),
    ]
)
