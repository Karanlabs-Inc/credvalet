import Foundation

/// Names used across the project, kept in one place so that renaming the
/// product is a one-file change.
public enum Brand {
    /// Lowercase product name, used in paths and identifiers.
    public static let name = "credvalet"
    /// Name shown to people.
    public static let displayName = "CredValet"
    /// Name of the command-line tool.
    public static let cli = "credvalet"
    /// Reverse-DNS identifier of the app bundle and its Keychain items.
    public static let bundleIdentifier = "com.karanlabs.credvalet"
    /// Scheme of references to records, as in `credvalet://project/service`.
    public static let referenceScheme = "credvalet"
    /// Prefix of the environment variables the tools read.
    public static let environmentPrefix = "CREDVALET"
    /// Version of the tools. Bumped by hand until releases are automated.
    public static let version = "0.2.1"
    /// The repository on GitHub that releases are published in, as
    /// owner and name. `install.sh` carries the same.
    public static let repository = "Karanlabs-Inc/credvalet"
    /// The team of the Developer ID that releases are signed with. A
    /// program signed by anybody else is not taken for an update, as
    /// `install.sh` installs none.
    public static let releaseTeam = "38RD97FWR3"
}
