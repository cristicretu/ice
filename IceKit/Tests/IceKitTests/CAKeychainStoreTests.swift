import Darwin
import Foundation
import Security
import Synchronization
import Testing
@testable import IceKit

@Suite("CA private key storage")
struct CAKeychainStoreTests {
    private final class MockBackend: CAKeychainBackend, Sendable {
        struct State {
            var dataProtectionItems: [String: Data] = [:]
            var loginItems: [String: Data] = [:]
            var dataProtectionWriteStatus: OSStatus = errSecSuccess
            var loginWriteStatus: OSStatus = errSecSuccess
            /// Not nil: the Keychain is locked, or macOS says no.
            var readStatus: OSStatus?
        }

        let state = Mutex(State())

        private func key(_ service: String, _ account: String) -> String { "\(service)|\(account)" }

        func read(service: String, account: String, dataProtection: Bool) -> CAKeychainReadResult {
            state.withLock { s in
                if let status = s.readStatus { return .failure(status) }
                if dataProtection && s.dataProtectionWriteStatus == errSecMissingEntitlement {
                    return .failure(errSecMissingEntitlement)
                }
                let dict = dataProtection ? s.dataProtectionItems : s.loginItems
                return dict[key(service, account)].map(CAKeychainReadResult.found) ?? .notFound
            }
        }

        func write(_ data: Data, service: String, account: String, label: String, dataProtection: Bool) -> OSStatus {
            state.withLock { s in
                let status = dataProtection ? s.dataProtectionWriteStatus : s.loginWriteStatus
                guard status == errSecSuccess else { return status }
                if dataProtection {
                    s.dataProtectionItems[key(service, account)] = data
                } else {
                    s.loginItems[key(service, account)] = data
                }
                return errSecSuccess
            }
        }

        func delete(service: String, account: String, dataProtection: Bool) -> OSStatus {
            state.withLock { s in
                if dataProtection {
                    s.dataProtectionItems.removeValue(forKey: key(service, account))
                } else {
                    s.loginItems.removeValue(forKey: key(service, account))
                }
                return errSecSuccess
            }
        }
    }

    private func tempURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("ice-ca-test-\(UUID().uuidString).json")
    }

    @Test("Saves CA credentials in the Data Protection Keychain with no file left on disk")
    func savesInDataProtectionKeychain() throws {
        let backend = MockBackend()
        let legacyURL = tempURL()
        defer { try? FileManager.default.removeItem(at: legacyURL) }

        let store = CAKeychainStore(legacyFileURL: legacyURL, useKeychain: true, backend: backend)
        let ca = try CertificateAuthority.generateNew()

        let storage = try store.save(ca.bundle)
        #expect(storage == .dataProtectionKeychain)
        #expect(!FileManager.default.fileExists(atPath: legacyURL.path))

        let loaded = try #require(try store.load())
        #expect(loaded.storage == .dataProtectionKeychain)
        #expect(loaded.bundle == ca.bundle)
    }

    @Test("Migrates a legacy ca-bundle.json into the Keychain and wipes the plaintext file")
    func migratesLegacyFileAndWipesDisk() throws {
        let backend = MockBackend()
        let legacyURL = tempURL()
        defer { try? FileManager.default.removeItem(at: legacyURL) }

        let ca = try CertificateAuthority.generateNew()
        try PrivateFile.write(JSONEncoder().encode(ca.bundle), to: legacyURL)
        #expect(FileManager.default.fileExists(atPath: legacyURL.path))

        let store = CAKeychainStore(legacyFileURL: legacyURL, useKeychain: true, backend: backend)
        let loaded = try #require(try store.load())
        #expect(loaded.storage == .dataProtectionKeychain)
        #expect(loaded.bundle == ca.bundle)
        #expect(!FileManager.default.fileExists(atPath: legacyURL.path))
    }

    @Test("Keeps the legacy file intact if migrating into Keychain fails")
    func preservesLegacyFileOnMigrationFailure() throws {
        let backend = MockBackend()
        backend.state.withLock { $0.dataProtectionWriteStatus = errSecInteractionNotAllowed }
        let legacyURL = tempURL()
        defer { try? FileManager.default.removeItem(at: legacyURL) }

        let ca = try CertificateAuthority.generateNew()
        try PrivateFile.write(JSONEncoder().encode(ca.bundle), to: legacyURL)

        let store = CAKeychainStore(legacyFileURL: legacyURL, useKeychain: true, backend: backend)
        let loaded = try #require(try store.load())
        #expect(loaded.storage == .privateFile)
        #expect(loaded.bundle == ca.bundle)
        #expect(FileManager.default.fileExists(atPath: legacyURL.path))
    }

    @Test("Falls back to Login Keychain when Data Protection Keychain lacks an entitlement, and throws on real Keychain errors")
    func fallsBackToLoginKeychainAndThrowsOnErrors() throws {
        let backend = MockBackend()
        backend.state.withLock { $0.dataProtectionWriteStatus = errSecMissingEntitlement }
        let legacyURL = tempURL()
        defer { try? FileManager.default.removeItem(at: legacyURL) }

        let store = CAKeychainStore(legacyFileURL: legacyURL, useKeychain: true, backend: backend)
        let ca = try CertificateAuthority.generateNew()

        let storage = try store.save(ca.bundle)
        #expect(storage == .loginKeychain)
        let loaded = try #require(try store.load())
        #expect(loaded.storage == .loginKeychain && loaded.bundle == ca.bundle)

        // Non-entitlement error must throw rather than silently writing plaintext to disk.
        backend.state.withLock { $0.dataProtectionWriteStatus = errSecAuthFailed }
        #expect(throws: CertificateAuthorityError.self) {
            try store.save(ca.bundle)
        }
        #expect(!FileManager.default.fileExists(atPath: legacyURL.path))
    }

    @Test("Remove deletes from both Keychains and wipes any leftover legacy file, while ignoring symlinks")
    func removeCleansEverythingAndIgnoresSymlinks() throws {
        let backend = MockBackend()
        let legacyURL = tempURL()
        let targetURL = tempURL()
        let linkURL = tempURL()
        defer {
            try? FileManager.default.removeItem(at: legacyURL)
            try? FileManager.default.removeItem(at: targetURL)
            try? FileManager.default.removeItem(at: linkURL)
        }

        let ca = try CertificateAuthority.generateNew()
        let store = CAKeychainStore(legacyFileURL: legacyURL, useKeychain: true, backend: backend)
        try store.save(ca.bundle)
        try PrivateFile.write(Data("stale".utf8), to: legacyURL)

        store.remove()
        #expect(try store.load() == nil)
        #expect(!FileManager.default.fileExists(atPath: legacyURL.path))

        // Symlink guard: wipeFile must never overwrite or delete the target of a symlink.
        try Data("keep-me".utf8).write(to: targetURL)
        try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: targetURL)
        CAKeychainStore.wipeFile(at: linkURL)
        #expect(try Data(contentsOf: targetURL) == Data("keep-me".utf8))
    }

    @Test("A Keychain that doesn’t answer isn’t taken for an empty one, so the trusted certificate isn’t replaced")
    func tellsLockedFromEmpty() throws {
        let backend = MockBackend(), file = tempURL()
        defer { try? FileManager.default.removeItem(at: file) }
        let store = CAKeychainStore(legacyFileURL: file, useKeychain: true, backend: backend)
        #expect(try store.load() == nil)
        let ca = try CertificateAuthority.generateNew()
        try store.save(ca.bundle)
        backend.state.withLock { $0.readStatus = errSecInteractionNotAllowed }
        #expect(throws: CertificateAuthorityError.self) { try store.load() }
        backend.state.withLock { $0.readStatus = nil }
        #expect(try store.load()?.bundle == ca.bundle)
    }

    @Test("The file from before stays until the Keychain has given its key back")
    func keepsFileUntilItIsSafe() throws {
        let backend = MockBackend(), file = tempURL()
        defer { try? FileManager.default.removeItem(at: file) }
        let store = CAKeychainStore(legacyFileURL: file, useKeychain: true, backend: backend), ca = try CertificateAuthority.generateNew()
        try PrivateFile.write(JSONEncoder().encode(ca.bundle), to: file)
        backend.state.withLock { $0.readStatus = errSecInteractionNotAllowed }
        #expect(try store.load()?.bundle == ca.bundle)
        #expect(FileManager.default.fileExists(atPath: file.path))
        // It takes the key and then doesn't give it back.
        #expect(throws: CertificateAuthorityError.self) { try store.save(ca.bundle) }
        #expect(FileManager.default.fileExists(atPath: file.path))
        backend.state.withLock { $0.readStatus = nil }
        let moved = try #require(try store.load())
        #expect(moved.bundle == ca.bundle && moved.storage == .dataProtectionKeychain && !FileManager.default.fileExists(atPath: file.path))
    }

    @Test("Dev mode stores CA credentials in a 0600 private file without touching the Keychain")
    func devModeUsesPrivateFile() throws {
        let backend = MockBackend()
        let legacyURL = tempURL()
        defer { try? FileManager.default.removeItem(at: legacyURL) }

        let ca = try CertificateAuthority.generateNew()
        let store = CAKeychainStore(legacyFileURL: legacyURL, useKeychain: false, backend: backend)
        let storage = try store.save(ca.bundle)
        #expect(storage == .privateFile)
        #expect(backend.state.withLock { $0.dataProtectionItems.isEmpty && $0.loginItems.isEmpty })

        var info = stat()
        #expect(stat(legacyURL.path, &info) == 0)
        #expect((info.st_mode & 0o777) == 0o600)

        let loaded = try #require(try store.load())
        #expect(loaded.storage == .privateFile && loaded.bundle == ca.bundle)
    }
}
