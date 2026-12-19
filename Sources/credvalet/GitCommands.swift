import ArgumentParser
import Foundation
import CredValetCore

struct GitSigningCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "git-signing", abstract: "Sign git commits with an SSH key from the vault.",
        discussion: """
            Tells git to sign commits and tags with a key that stays in the vault. \
            git asks \(Brand.displayName)'s agent for each signature, and you are asked \
            if the key's level says so.

              \(Brand.cli) add keys/signing --generate-ssh-key
              \(Brand.cli) git-signing keys/signing            (every repository)
              \(Brand.cli) git-signing keys/signing --local    (this repository only)
              \(Brand.cli) git-signing keys/signing --print    (show the git settings, change nothing)

            To have the signatures shown as verified, add the public key this \
            prints to your account on GitHub or GitLab as a signing key.
            """)

    @Argument(help: "The SSH key record to sign with.")
    var ref: Ref

    @Flag(help: "Set it up for the repository in the current directory only.")
    var local = false

    @Flag(name: .customLong("print"), help: "Print the git settings instead of changing them.")
    var printOnly = false

    func run() throws {
        try attempt {
            let client = try connect()
            let record = try client.call(Describe(ref: ref))
            guard record.kind == .sshKey,
                  let publicKey = record.fields.first(where: { $0.name == "publicKey" })?.value else {
                throw CredValetError.invalid("\(ref) is not an SSH key")
            }
            guard let socket = try client.call(Status()).sshAgentSocket else {
                throw CredValetError.unavailable("the SSH agent is not running, so nothing could sign")
            }

            let helper = CredValetPaths.resolve().home.appendingPathComponent("bin/git-sign")
            let settings = Self.settings(publicKey: publicKey, helper: helper.path)
            let scope = local ? "--local" : "--global"
            if printOnly {
                for (name, value) in settings {
                    print("git config \(scope) \(name) \(Self.quoted(value))")
                }
                print("# \(helper.path):")
                print(Self.helperScript(agentSocket: socket), terminator: "")
                return
            }

            try Self.writeHelper(agentSocket: socket, to: helper)
            for (name, value) in settings {
                try Self.git(["config", scope, name, value])
            }
            print("git now signs with \(ref) in \(local ? "this repository" : "every repository").")
            print("Add this as a signing key where your commits are shown:")
            print(publicKey)
        }
    }

    /// The git settings that make it sign with a key held by an agent.
    static func settings(publicKey: String, helper: String) -> [(String, String)] {
        [
            ("gpg.format", "ssh"),
            // A literal key rather than a file: git then asks the agent.
            ("user.signingkey", "key::" + publicKey),
            ("gpg.ssh.program", helper),
            ("commit.gpgsign", "true"),
            ("tag.gpgsign", "true"),
        ]
    }

    /// git runs one program to sign and gives it no way to say which agent
    /// to use. This is that program: ssh-keygen, pointed at the vault's
    /// agent.
    static func helperScript(agentSocket: String) -> String {
        """
        #!/bin/sh
        # Written by `\(Brand.cli) git-signing`. git runs this to sign commits with a key
        # that stays in \(Brand.displayName): it is ssh-keygen, asking \(Brand.displayName)'s agent.
        SSH_AUTH_SOCK=\(quoted(agentSocket)) exec /usr/bin/ssh-keygen "$@"

        """
    }

    static func writeHelper(agentSocket: String, to file: URL) throws {
        do {
            try FileManager.default.createDirectory(
                at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            try helperScript(agentSocket: agentSocket).write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        } catch {
            throw CredValetError.storage("cannot write \(file.path): \(error.localizedDescription)")
        }
    }

    /// Quotes a word for a POSIX shell.
    static func quoted(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func git(_ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = arguments
        do {
            try process.run()
        } catch {
            throw CredValetError.failed("cannot run git: \(error.localizedDescription)")
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw CredValetError.failed("git \(arguments.prefix(3).joined(separator: " ")) failed")
        }
    }
}
