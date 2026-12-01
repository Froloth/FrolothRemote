// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "kc-secret",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
    ],
    products: [
        .executable(name: "kc-secret", targets: ["kc-secret"]),
        .executable(name: "KCSecretMac", targets: ["KCSecretMac"]),
        .library(name: "KcSecretDomain", targets: ["KcSecretDomain"]),
        .library(name: "KcSecretCrypto", targets: ["KcSecretCrypto"]),
        .library(name: "KcSecretStorage", targets: ["KcSecretStorage"]),
        .library(name: "KcSecretProtocol", targets: ["KcSecretProtocol"]),
        .library(name: "KcSecretMacRuntime", targets: ["KcSecretMacRuntime"]),
        .library(name: "KcSecretCore", targets: ["KcSecretCore"]),
    ],
    dependencies: [
        .package(url: "https://github.com/oozoofrog/Swiftail.git", .upToNextMinor(from: "0.1.2")),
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
            dependencies: ["KcSecretDomain", "KcSecretCrypto", "KcSecretProtocol"]
        ),
        .target(
            name: "KcSecretProtocol",
            dependencies: ["KcSecretDomain", "KcSecretCrypto"]
        ),
        .target(
            name: "KcSecretMacRuntime",
            dependencies: [
                "KcSecretDomain",
                "KcSecretCrypto",
                "KcSecretStorage",
                "KcSecretProtocol",
                .product(name: "Swiftail", package: "Swiftail"),
                .product(name: "SwiftailPairing", package: "Swiftail"),
                .product(name: "SwiftailCertificates", package: "Swiftail"),
                .product(name: "SwiftailLoopback", package: "Swiftail"),
            ]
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
        .executableTarget(
            name: "KCSecretMac",
            dependencies: [
                "KcSecretDomain",
                "KcSecretCrypto",
                "KcSecretStorage",
                "KcSecretProtocol",
                "KcSecretMacRuntime",
            ],
            resources: [
                .process("Resources"),
            ]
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
                .product(name: "SwiftailPairing", package: "Swiftail"),
            ]
        ),
    ]
)
