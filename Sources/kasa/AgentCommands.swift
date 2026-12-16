import ArgumentParser
import Foundation
import KasaCore

// Commands that connect agents to the vault. They are filled in together
// with the KasaMCP module.

struct SetupCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "setup", abstract: "Teach your agents to use \(Brand.displayName).")

    func run() throws {
        warn("\(Brand.cli) setup is not available in this build yet.")
        throw ExitCode(69)
    }
}

struct MCPCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "mcp", abstract: "Serve the Model Context Protocol on standard input and output.")

    func run() throws {
        warn("\(Brand.cli) mcp is not available in this build yet.")
        throw ExitCode(69)
    }
}

struct HookCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "hook", abstract: "Entry points for agent hooks.", shouldDisplay: false)

    func run() throws {
        warn("\(Brand.cli) hook is not available in this build yet.")
        throw ExitCode(69)
    }
}

struct GitSignCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "git-sign", abstract: "Sign git commits with an SSH key from the vault.", shouldDisplay: false)

    func run() throws {
        warn("\(Brand.cli) git-sign is not available in this build yet.")
        throw ExitCode(69)
    }
}
