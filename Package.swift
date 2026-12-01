// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "kc-secret",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: [
        .executable(name: "kc-secret", targets: ["kc-secret"]),
        .library(name: "KcSecretDomain", targets: ["KcSecretDomain"]),
        .library(name: "KcSecretCrypto", targets: ["KcSecretCrypto"]),
        .library(name: "KcSecretStorage", targets: ["KcSecretStorage"]),
        .library(name: "KcSecretProtocol", targets: ["KcSecretProtocol"]),
        .library(name: "KcSecretMacRuntime", targets: ["KcSecretMacRuntime"]),
        .library(name: "KcSecretCore", targets: ["KcSecretCore"]),
    ],
    targets: [
        .target(
            name: "KcSecretDomain"
        ),
        .target(
            name: "KcSecretCrypto",
            dependencies: ["KcSecretDomain"]
        ),
        .target(
            name: "KcSecretStorage",
            dependencies: ["KcSecretDomain", "KcSecretCrypto"]
        ),
        .target(
            name: "KcSecretProtocol",
            dependencies: ["KcSecretDomain", "KcSecretCrypto"]
        ),
        .target(
            name: "KcSecretMacRuntime",
            dependencies: ["KcSecretDomain", "KcSecretCrypto", "KcSecretStorage", "KcSecretProtocol"]
        ),
        .target(
            name: "KcSecretCore",
            dependencies: [
                "KcSecretDomain",
                "KcSecretCrypto",
                "KcSecretStorage",
                "KcSecretProtocol",
                "KcSecretMacRuntime",
            ]
        ),
        .executableTarget(
            name: "kc-secret",
            dependencies: ["KcSecretCore"]
        ),
        .testTarget(
            name: "KcSecretCoreTests",
            dependencies: [
                "KcSecretCore",
                "KcSecretDomain",
                "KcSecretCrypto",
                "KcSecretStorage",
                "KcSecretProtocol",
                "KcSecretMacRuntime",
            ]
        ),
    ]
)
