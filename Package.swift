// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "kc-secret",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "kc-secret", targets: ["kc-secret"]),
        .library(name: "KcSecretCore", targets: ["KcSecretCore"]),
    ],
    targets: [
        .target(
            name: "KcSecretCore"
        ),
        .executableTarget(
            name: "kc-secret",
            dependencies: ["KcSecretCore"]
        ),
        .testTarget(
            name: "KcSecretCoreTests",
            dependencies: ["KcSecretCore"]
        ),
    ]
)
