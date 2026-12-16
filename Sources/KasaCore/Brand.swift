import Foundation

/// Names used across the project, kept in one place so that renaming the
/// product is a one-file change.
public enum Brand {
    /// Lowercase product name, used in paths and identifiers.
    public static let name = "kasa"
    /// Name shown to people.
    public static let displayName = "Kasa"
    /// Name of the command-line tool.
    public static let cli = "kasa"
    /// Reverse-DNS identifier of the app bundle and its Keychain items.
    public static let bundleIdentifier = "com.karanlabs.kasa"
    /// Scheme of references to records, as in `kasa://project/service`.
    public static let referenceScheme = "kasa"
    /// Prefix of the environment variables the tools read.
    public static let environmentPrefix = "KASA"
    /// Version of the tools. Bumped by hand until releases are automated.
    public static let version = "0.1.0"
}
