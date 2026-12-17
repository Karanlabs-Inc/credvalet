// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "kasa",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "kasa", targets: ["kasa"]),
        .executable(name: "kasad", targets: ["kasad"]),
        .executable(name: "KasaApp", targets: ["KasaApp"]),
        .library(name: "KasaCore", targets: ["KasaCore"]),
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
        .target(name: "KasaCore"),

        // ssh-agent protocol server and OpenSSH key handling. Self-contained.
        .target(name: "KasaSSH"),

        // Local intercepting proxy that attaches credentials to outbound
        // requests. Self-contained; the daemon supplies the policy.
        .target(
            name: "KasaProxy",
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
        .target(name: "KasaDaemon", dependencies: ["KasaCore", "KasaSSH", "KasaProxy"]),

        // What connects agents to the vault: the Model Context Protocol
        // server, the setup that teaches agents to use it, and their hooks.
        // A client of the daemon, like the command line tool.
        .target(name: "KasaMCP", dependencies: ["KasaCore"]),

        // `kasa`: the command-line door used by people and agents.
        .executableTarget(
            name: "kasa",
            dependencies: [
                "KasaCore",
                "KasaMCP",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ]
        ),

        // `kasad`: headless daemon for development, CI and servers.
        .executableTarget(name: "kasad", dependencies: ["KasaDaemon"]),

        // Menu bar app. Hosts the daemon in-process and owns the UI.
        .executableTarget(name: "KasaApp", dependencies: ["KasaCore", "KasaDaemon"]),

        .testTarget(name: "KasaCoreTests", dependencies: ["KasaCore"]),
        .testTarget(name: "KasaSSHTests", dependencies: ["KasaSSH"]),
        .testTarget(
            name: "KasaProxyTests",
            dependencies: [
                "KasaProxy",
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOHTTP1", package: "swift-nio"),
                .product(name: "NIOSSL", package: "swift-nio-ssl"),
            ]
        ),
        .testTarget(name: "KasaDaemonTests", dependencies: ["KasaDaemon", "KasaCore", "KasaProxy", "kasa", "kasad"]),
        .testTarget(name: "KasaAppTests", dependencies: ["KasaApp", "KasaCore", "KasaDaemon", "kasad"]),
        // The MCP tests talk to a real daemon, and `run` needs `kasad` as
        // the program that starts commands.
        .testTarget(name: "KasaMCPTests", dependencies: ["KasaMCP", "KasaCore", "KasaDaemon", "kasa", "kasad"]),
    ],
    swiftLanguageModes: [.v5]
)
