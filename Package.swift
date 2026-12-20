// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "credvalet",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "credvalet", targets: ["credvalet"]),
        .executable(name: "credvaletd", targets: ["credvaletd"]),
        .executable(name: "CredValetApp", targets: ["CredValetApp"]),
        .library(name: "CredValetCore", targets: ["CredValetCore"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.3.0"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.65.0"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.26.0"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.2.0"),
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.1.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
    ],
    targets: [
        // Models, vault format, policy, audit log, redaction and the IPC
        // protocol. Depends on nothing but Foundation and CryptoKit.
        .target(name: "CredValetCore"),

        // ssh-agent protocol server and OpenSSH key handling. Self-contained.
        .target(name: "CredValetSSH"),

        // Local intercepting proxy that attaches credentials to outbound
        // requests. Self-contained; the daemon supplies the policy.
        .target(
            name: "CredValetProxy",
            dependencies: [
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOHTTP1", package: "swift-nio"),
                .product(name: "NIOSSL", package: "swift-nio-ssl"),
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            exclude: ["README.md"]
        ),

        // The service that owns the vault: socket server, brokers, approvals.
        .target(name: "CredValetDaemon", dependencies: ["CredValetCore", "CredValetSSH", "CredValetProxy"]),

        // What connects agents to the vault: the Model Context Protocol
        // server, the setup that teaches agents to use it, and their hooks.
        // A client of the daemon, like the command line tool.
        .target(name: "CredValetMCP", dependencies: ["CredValetCore"]),

        // `credvalet`: the command-line door used by people and agents.
        .executableTarget(
            name: "credvalet",
            dependencies: [
                "CredValetCore",
                "CredValetMCP",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ]
        ),

        // `credvaletd`: the daemon without the app. Run in a terminal, or
        // in the background by launchd (`credvalet service`).
        .executableTarget(name: "credvaletd", dependencies: ["CredValetDaemon"]),

        // Menu bar app. Hosts the daemon in-process and owns the UI.
        .executableTarget(name: "CredValetApp", dependencies: ["CredValetCore", "CredValetDaemon"]),

        .testTarget(name: "CredValetCoreTests", dependencies: ["CredValetCore"]),
        .testTarget(name: "CredValetSSHTests", dependencies: ["CredValetSSH"]),
        .testTarget(
            name: "CredValetProxyTests",
            dependencies: [
                "CredValetProxy",
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOHTTP1", package: "swift-nio"),
                .product(name: "NIOSSL", package: "swift-nio-ssl"),
            ]
        ),
        .testTarget(name: "CredValetDaemonTests", dependencies: ["CredValetDaemon", "CredValetCore", "CredValetProxy", "credvalet", "credvaletd"]),
        .testTarget(name: "CredValetAppTests", dependencies: ["CredValetApp", "CredValetCore", "CredValetDaemon", "credvaletd"]),
        // The MCP tests talk to a real daemon, and `run` needs `credvaletd` as
        // the program that starts commands.
        .testTarget(name: "CredValetMCPTests", dependencies: ["CredValetMCP", "CredValetCore", "CredValetDaemon", "credvalet", "credvaletd"]),
    ],
    swiftLanguageModes: [.v5]
)
