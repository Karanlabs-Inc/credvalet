import ArgumentParser
import Foundation
import CredValetCore

struct CredValet: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: Brand.cli,
        abstract: "Use credentials without reading them.",
        discussion: """
            \(Brand.displayName) keeps API keys, tokens, SSH keys and server details in one \
            encrypted vault. This command can find records and use them. It cannot \
            print a secret: no subcommand does.

            Typical use:
              \(Brand.cli) find anthropic
              \(Brand.cli) http GET https://api.anthropic.com/v1/models
              \(Brand.cli) run --with myapp/stripe -- npm run sync
              \(Brand.cli) ssh hetzner/web1

            References are written credvalet://project/service or just project/service.
            """,
        version: Brand.version,
        subcommands: [
            StatusCommand.self, FindCommand.self, ShowCommand.self, ReviewCommand.self, ServicesCommand.self,
            AddCommand.self, SetCommand.self, EditCommand.self, RemoveCommand.self, ImportCommand.self,
            RunCommand.self, HTTPCommand.self, TestCommand.self, CheckCommand.self, SSHCommand.self, GitSigningCommand.self,
            GrantsCommand.self, SessionCommand.self, RulesCommand.self, AuditCommand.self,
            SetupCommand.self, ServerKeysCommand.self, MCPCommand.self, HookCommand.self, ServiceCommand.self,
            UpdateCommand.self,
        ])
}

// Before the command, which ends the program when it is done.
UpdateNotice.show()
CredValet.main()
