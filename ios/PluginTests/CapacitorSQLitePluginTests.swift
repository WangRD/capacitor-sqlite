import Security
import XCTest
@testable import Plugin

class CapacitorSQLiteTests: XCTestCase {

    func testEcho() {
        // This is an example of a functional test case for a plugin.
        // Use XCTAssert and related functions to verify your tests produce the correct results.

        let implementation = CapacitorSQLite()
        let value = "Hello, World!"
        let result = implementation.echo(value)

        XCTAssertEqual(value, result)
    }

    func testDatabaseSecretUsesRecoverableWhenUnlockedProtection() throws {
        let service = "com.funmatter.knowpolis.tests.\(UUID().uuidString)"
        let wrapper = KeychainWrapper()
        defer {
            try? wrapper.deleteGenericPasswordFor(
                account: databaseKeyAccount,
                service: service)
        }

        try wrapper.storeGenericPasswordFor(
            account: databaseKeyAccount,
            service: service,
            password: "test-secret")

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: databaseKeyAccount,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        XCTAssertEqual(
            SecItemCopyMatching(query as CFDictionary, &item),
            errSecSuccess)
        let attributes = try XCTUnwrap(item as? [String: Any])
        XCTAssertEqual(
            attributes[kSecAttrAccessible as String] as? String,
            kSecAttrAccessibleWhenUnlocked as String)
    }

    func testMissingCurrentSecretDoesNotMigrateLegacyAccount() throws {
        let currentService = "com.funmatter.knowpolis.tests.\(UUID().uuidString)"
        let legacyService = "unlockSecret"
        let legacyAccount = "CapacitorSQLitePlugin"
        let wrapper = KeychainWrapper()
        defer {
            try? wrapper.deleteGenericPasswordFor(
                account: databaseKeyAccount,
                service: currentService)
            try? wrapper.deleteGenericPasswordFor(
                account: legacyAccount,
                service: legacyService)
        }

        try wrapper.storeGenericPasswordFor(
            account: legacyAccount,
            service: legacyService,
            password: "legacy-secret")

        XCTAssertFalse(try UtilsSecret.isPassphrase(service: currentService))
        XCTAssertNil(try UtilsSecret.getPassphrase(service: currentService))
    }

    func testClearSecretDeletesExactKeychainItem() throws {
        let service = "com.funmatter.knowpolis.tests.\(UUID().uuidString)"
        try UtilsSecret.setPassphrase(
            service: service,
            passphrase: "test-secret")

        try UtilsSecret.clearEncryptionSecret(
            prefix: service,
            databaseLocation: "Documents")

        XCTAssertNil(try UtilsSecret.getPassphrase(service: service))
    }
}
