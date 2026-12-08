// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "KcSecretShared",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
        .watchOS(.v11),
    ],
    products: [
        .library(name: "KcSecretDomain", targets: ["KcSecretDomain"]),
        .library(name: "KcSecretCrypto", targets: ["KcSecretCrypto"]),
        .library(name: "KcSecretStorage", targets: ["KcSecretStorage"]),
        .library(name: "KcSecretProtocol", targets: ["KcSecretProtocol"]),
        .library(name: "KcSecretAppCore", targets: ["KcSecretAppCore"]),
        .library(name: "KcSecretDesign", targets: ["KcSecretDesign"]),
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
            name: "KcSecretProtocol",
            dependencies: ["KcSecretDomain", "KcSecretCrypto"]
        ),
        .target(
            name: "KcSecretStorage",
            dependencies: ["KcSecretDomain", "KcSecretCrypto", "KcSecretProtocol"]
        ),
        .target(
            name: "KcSecretAppCore",
            dependencies: ["KcSecretDomain", "KcSecretCrypto", "KcSecretProtocol", "KcSecretStorage"]
        ),
        .target(
            name: "KcSecretDesign",
            resources: [.process("Assets.xcassets")]
        ),
    ]
)
