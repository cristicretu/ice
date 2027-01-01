import Darwin
import Foundation
import Security

public enum CAKeychainReadResult: Equatable, Sendable {
    case found(Data)
    case notFound
    case failure(OSStatus)
}

/// Low-level Keychain operations, abstracted so `CAKeychainStore` can be tested without touching the host's Keychain.
public protocol CAKeychainBackend: Sendable {
    func read(service: String, account: String, dataProtection: Bool) -> CAKeychainReadResult
    func write(_ data: Data, service: String, account: String, label: String, dataProtection: Bool) -> OSStatus
    func delete(service: String, account: String, dataProtection: Bool) -> OSStatus
}

/// Uses macOS Keychain Services directly.
///
/// Prefers the Data Protection Keychain (`kSecUseDataProtectionKeychain`), which isolates the item by code-signing
/// team and application identifier so no other program running as the user can read Ice's CA private key. Falls back
/// to the Login Keychain with an app-bound ACL only when the build lacks a provisioning profile (`errSecMissingEntitlement`).
public struct SystemCAKeychainBackend: CAKeychainBackend, Sendable {
    public init() {}

    public func read(service: String, account: String, dataProtection: Bool) -> CAKeychainReadResult {
        var query = baseQuery(service: service, account: account, dataProtection: dataProtection)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            return (result as? Data).map(CAKeychainReadResult.found) ?? .notFound
        case errSecItemNotFound:
            return .notFound
        default:
            return .failure(status)
        }
    }

    public func write(_ data: Data, service: String, account: String, label: String, dataProtection: Bool) -> OSStatus {
        let query = baseQuery(service: service, account: account, dataProtection: dataProtection)
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrLabel as String: label
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess { return errSecSuccess }
        guard updateStatus == errSecItemNotFound else { return updateStatus }

        var attributes = query
        attributes[kSecValueData as String] = data
        attributes[kSecAttrLabel as String] = label
        if dataProtection {
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        return SecItemAdd(attributes as CFDictionary, nil)
    }

    public func delete(service: String, account: String, dataProtection: Bool) -> OSStatus {
        let query = baseQuery(service: service, account: account, dataProtection: dataProtection)
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecItemNotFound ? errSecSuccess : status
    }

    private func baseQuery(service: String, account: String, dataProtection: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any
        ]
        if dataProtection {
            query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue
        }
        return query
    }
}

/// Keeps the key of Ice's certificate in the Keychain, and moves it there from the file that Ice up to 0.1.1 kept it in.
///
/// The certificate that macOS trusts is worth nothing without its key. So “the Keychain has none” and “the Keychain doesn't
/// answer” are never the same: after the first Ice makes a new certificate, after the second it must not.
public struct CAKeychainStore: Sendable {
    public enum StorageKind: Equatable, Sendable {
        case dataProtectionKeychain
        case loginKeychain
        case privateFile
    }

    public let service: String
    public let account: String
    public let label: String
    public let legacyFileURL: URL
    public let useKeychain: Bool
    private let backend: any CAKeychainBackend

    public init(
        service: String = IceIdentifiers.keychainService,
        account: String = "root-ca",
        label: String = "Ice Local Inspection CA Private Key",
        legacyFileURL: URL = IceSharedContainer.caBundleURL,
        useKeychain: Bool = !IceSharedContainer.isDevCopy,
        backend: any CAKeychainBackend = SystemCAKeychainBackend()
    ) {
        self.service = service
        self.account = account
        self.label = label
        self.legacyFileURL = legacyFileURL
        self.useKeychain = useKeychain
        self.backend = backend
    }

    /// Nil when there is none yet. Throws when macOS doesn't hand it over, and then there may well be one.
    public func load() throws -> (bundle: CACredentialBundle, storage: StorageKind)? {
        let legacy = readLegacyFile()
        guard useKeychain else { return legacy.map { ($0, .privateFile) } }
        do {
            if let kept = try readFromKeychain() {
                Self.wipeFile(at: legacyFileURL)
                return kept
            }
        } catch {
            guard let legacy else { throw error }
            return (legacy, .privateFile)
        }
        guard let legacy else { return nil }
        // When it can't move, it stays where it is, and the next launch tries again.
        return (legacy, (try? save(legacy)) ?? .privateFile)
    }

    /// The file from before only goes once the Keychain has given the same key back.
    @discardableResult
    public func save(_ bundle: CACredentialBundle) throws -> StorageKind {
        let data = try JSONEncoder().encode(bundle)
        guard useKeychain else {
            try PrivateFile.write(data, to: legacyFileURL)
            return .privateFile
        }
        var status = backend.write(data, service: service, account: account, label: label, dataProtection: true)
        if status == errSecMissingEntitlement {
            status = backend.write(data, service: service, account: account, label: label, dataProtection: false)
        }
        guard status == errSecSuccess else { throw CertificateAuthorityError.keychainError(status) }
        guard let kept = try readFromKeychain(), kept.bundle == bundle else { throw CertificateAuthorityError.keychainError(errSecItemNotFound) }
        Self.wipeFile(at: legacyFileURL)
        return kept.storage
    }

    /// Deletes the key wherever it may be.
    public func remove() {
        if useKeychain {
            _ = backend.delete(service: service, account: account, dataProtection: true)
            _ = backend.delete(service: service, account: account, dataProtection: false)
        }
        Self.wipeFile(at: legacyFileURL)
    }

    private func readFromKeychain() throws -> (bundle: CACredentialBundle, storage: StorageKind)? {
        for (dataProtection, kind) in [(true, StorageKind.dataProtectionKeychain), (false, StorageKind.loginKeychain)] {
            switch backend.read(service: service, account: account, dataProtection: dataProtection) {
            case .found(let data):
                if let bundle = try? JSONDecoder().decode(CACredentialBundle.self, from: data) { return (bundle, kind) }
            // A build without a provisioning profile has no access to this one at all, so nothing of Ice can be in it.
            case .notFound, .failure(errSecMissingEntitlement):
                continue
            case .failure(let status):
                throw CertificateAuthorityError.keychainError(status)
            }
        }
        return nil
    }

    private func readLegacyFile() -> CACredentialBundle? {
        guard let data = try? Data(contentsOf: legacyFileURL) else { return nil }
        return try? JSONDecoder().decode(CACredentialBundle.self, from: data)
    }

    /// Deletes a file and writes zeros over it first. That is a try and not a promise: the disk may keep the old blocks, and so
    /// may a backup.
    public static func wipeFile(at url: URL) {
        var info = stat()
        guard lstat(url.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return }
        let fd = open(url.path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            let size = Int(min(info.st_size, 1024 * 1024))
            if size > 0 {
                let zeros = [UInt8](repeating: 0, count: min(size, 4096))
                var remaining = size
                while remaining > 0 {
                    let chunk = min(remaining, zeros.count)
                    let written = zeros.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, chunk) }
                    if written <= 0 { break }
                    remaining -= written
                }
                _ = fsync(fd)
            }
            Darwin.close(fd)
        }
        _ = unlink(url.path)
    }
}
