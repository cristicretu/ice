import Foundation

/// Who may be at the other end of the XPC connection.
///
/// The system checks these against the message's own audit token, before a message is delivered. Asking for the
/// process ID and looking the process up afterwards isn't the same: the ID can belong to another process by then,
/// and a program can write any identifier or team into an ad hoc signature.
public enum PeerIdentity {
    /// Only the app may read what the extension saw, change its rules, or hand it a certificate.
    public static let app = requirement(for: IceIdentifiers.appBundleID)
    /// The app hands over the certificate's private key, so it checks the extension just as well.
    public static let networkExtension = requirement(for: IceIdentifiers.extensionBundleID)

    static func requirement(for identifier: String) -> String {
        "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(IceIdentifiers.teamID)\""
    }
}
