import AppKit
import Foundation
import IceKit
import OSLog
import UniformTypeIdentifiers

/// Manages Ice's local Inspection Root CA: generation, secure persistence,
/// checking whether macOS trusts it, PEM export, and asking macOS to trust it.
@Observable
final class LocalCAManager {
    private nonisolated static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "LocalCAManager")
    private let keyStore = CAKeychainStore(legacyFileURL: IceSharedContainer.caBundleURL, useKeychain: !IceSharedContainer.isDevCopy)

    private(set) var ca: CertificateAuthority?
    private var keyStorage: CAKeychainStore.StorageKind?
    private(set) var isTrustedBySystem = false
    private(set) var isInstallingTrust = false
    private(set) var lastError: String?

    var fingerprint: String {
        ca?.bundle.sha256Fingerprint ?? "Not Generated"
    }

    var createdAt: Date? {
        ca?.bundle.createdAt
    }

    var isKeyInKeychain: Bool { keyStorage == .dataProtectionKeychain || keyStorage == .loginKeychain }

    init() {
        loadOrGenerate()
    }

    private func loadOrGenerate() {
        do {
            if let saved = try keyStore.load(), let loaded = try? CertificateAuthority(bundle: saved.bundle) {
                ca = loaded
                keyStorage = saved.storage
                lastError = nil
                refreshTrustStatus()
                return
            }
        } catch {
            // There may be one that macOS trusts. A new one in its place would end reading without a word, and for good.
            lastError = error.localizedDescription
            Self.logger.error("The Keychain didn't hand over the certificate's key: \(error.localizedDescription, privacy: .public)")
            return
        }
        regenerate()
    }

    /// When the Keychain didn't answer at launch, somebody who looks at the certificate is the moment to ask again.
    func loadIfMissing() {
        if ca == nil { loadOrGenerate() }
    }

    private func regenerate() {
        do {
            let generated = try CertificateAuthority.generateNew()
            // Whoever has the key can pose as any site to this Mac.
            self.keyStorage = try keyStore.save(generated.bundle)
            self.ca = generated
            self.lastError = nil
            refreshTrustStatus()
            Self.logger.notice("Generated new Ice Local Inspection CA (\(generated.bundle.sha256Fingerprint, privacy: .public))")
        } catch {
            self.lastError = error.localizedDescription
            Self.logger.error("Failed to generate CA: \(error.localizedDescription, privacy: .public)")
        }
    }

    func refreshTrustStatus() {
        guard let ca else {
            isTrustedBySystem = false
            return
        }
        Task {
            let trusted = await Self.evaluateSystemTrust(for: ca)
            self.isTrustedBySystem = trusted
        }
    }

    /// Presents a native save panel so the user can export the Root CA PEM certificate.
    func exportRootCAPEM() {
        guard let ca else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "IceLocalInspectionCA.pem"
        panel.allowedContentTypes = [.x509Certificate, .plainText]
        panel.canCreateDirectories = true

        if panel.runModal() == .OK, let dest = panel.url {
            do {
                try ca.bundle.rootCertificatePEM.write(to: dest, atomically: true, encoding: .utf8)
                lastError = nil
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    /// For those who would rather type it. The certificate is part of it, so no file waits somewhere to be exchanged.
    func trustTerminalCommand() -> String {
        guard let ca else { return "" }
        let certificate = ca.bundle.rootCertificatePEM.trimmingCharacters(in: .whitespacesAndNewlines)
        return "echo '\(certificate)' | sudo security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain /dev/stdin"
    }

    /// Asks for an administrator's password, and stays out of the way of the window while macOS does so.
    func trustOnThisMac(onComplete: @escaping () -> Void = {}) {
        guard !isInstallingTrust, let ca else { return }
        isInstallingTrust = true
        lastError = nil
        Task {
            let problem = await Self.trust(ca)
            isTrustedBySystem = await Self.evaluateSystemTrust(for: ca)
            isInstallingTrust = false
            lastError = problem
            onComplete()
        }
    }

    /// Takes every certificate Ice ever made on this Mac out of the keychain, and macOS's trust in it. macOS asks for an
    /// administrator's password if one of them is trusted. The key is deleted and not only put in the Trash.
    func remove() async -> RemovalStep.Answer {
        if let reason = await Self.untrustAll() {
            refreshTrustStatus()
            return .kept(because: reason)
        }
        keyStore.remove()
        keyStorage = nil
        isTrustedBySystem = false
        return .gone
    }

    /// Why one of them is still trusted, or nil.
    @concurrent
    private static func untrustAll() async -> String? {
        let wanted: [CFString: Any] = [
            kSecClass: kSecClassCertificate, kSecAttrLabel: IceIdentifiers.rootCACommonName, kSecMatchLimit: kSecMatchLimitAll, kSecReturnRef: true
        ]
        var found: CFTypeRef?
        guard SecItemCopyMatching(wanted as CFDictionary, &found) == errSecSuccess, let certificates = found as? [SecCertificate] else { return nil }
        for certificate in certificates {
            for domain in [SecTrustSettingsDomain.admin, .user] {
                var settings: CFArray?
                guard SecTrustSettingsCopyTrustSettings(certificate, domain, &settings) == errSecSuccess else { continue }
                let status = SecTrustSettingsRemoveTrustSettings(certificate, domain)
                if status == errSecUserCanceled || status == errAuthorizationCanceled { return "It needs an administrator’s permission." }
                guard status == errSecSuccess else { return SecCopyErrorMessageString(status, nil) as String? ?? "Error \(status)" }
            }
            // One that was added in Terminal lies in the system's keychain and stays. Without trust it is good for nothing.
            let status = SecItemDelete([kSecClass: kSecClassCertificate, kSecMatchItemList: [certificate]] as CFDictionary)
            if status != errSecSuccess { logger.notice("A certificate stays in the keychain, without trust (\(status, privacy: .public))") }
        }
        return nil
    }

    @concurrent
    private static func evaluateSystemTrust(for ca: CertificateAuthority) async -> Bool {
        ca.isRootCATrustedBySystem()
    }

    /// macOS itself asks for an administrator's password, and says what for. Nothing runs as root, and no file waits somewhere
    /// to be exchanged for another one. Only websites may be proven with it, no programs and no mail.
    @concurrent
    private static func trust(_ ca: CertificateAuthority) async -> String? {
        do {
            let root = try ca.secRootCertificate()
            // The reader finds it in Keychain Access then, and can remove it there.
            var status = SecItemAdd([kSecClass: kSecClassCertificate, kSecValueRef: root] as CFDictionary, nil)
            if status == errSecSuccess || status == errSecDuplicateItem {
                let forWebsites: [String: Any] = [
                    kSecTrustSettingsPolicy: SecPolicyCreateSSL(true, nil),
                    kSecTrustSettingsResult: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)
                ]
                status = SecTrustSettingsSetTrustSettings(root, .admin, [forWebsites] as CFArray)
            }
            if status == errSecSuccess || status == errSecUserCanceled || status == errAuthorizationCanceled { return nil }
            return "macOS didn’t take the certificate. \(SecCopyErrorMessageString(status, nil) as String? ?? "Error \(status)")"
        } catch {
            return error.localizedDescription
        }
    }
}
