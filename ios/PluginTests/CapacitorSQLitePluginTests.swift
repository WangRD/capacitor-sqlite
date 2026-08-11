import Security
import XCTest
#if canImport(CapacitorSQLitePlugin)
@testable import CapacitorSQLitePlugin
#else
@testable import Plugin
#endif

private final class TestKeychainSecurityClient: KeychainSecurityClient {
    private(set) var addedQueries: [[String: Any]] = []
    private(set) var matchedQueries: [[String: Any]] = []
    private(set) var deletedQueries: [[String: Any]] = []
    private var values: [String: Data] = [:]

    private func dictionary(_ value: CFDictionary) -> [String: Any] {
        value as NSDictionary as? [String: Any] ?? [:]
    }

    private func key(_ query: [String: Any]) -> String {
        let account = query[kSecAttrAccount as String] as? String ?? ""
        let service = query[kSecAttrService as String] as? String ?? ""
        return "\(service)|\(account)"
    }

    func seed(account: String, service: String, password: String) {
        values["\(service)|\(account)"] = Data(password.utf8)
    }

    func add(_ query: CFDictionary) -> OSStatus {
        let query = dictionary(query)
        addedQueries.append(query)
        let itemKey = key(query)
        guard values[itemKey] == nil else { return errSecDuplicateItem }
        guard let data = query[kSecValueData as String] as? Data else { return errSecParam }
        values[itemKey] = data
        return errSecSuccess
    }

    func copyMatching(_ query: CFDictionary,
                      result: UnsafeMutablePointer<CFTypeRef?>) -> OSStatus {
        let query = dictionary(query)
        matchedQueries.append(query)
        guard let data = values[key(query)] else { return errSecItemNotFound }
        result.pointee = data as CFData
        return errSecSuccess
    }

    func update(_ query: CFDictionary, attributes: CFDictionary) -> OSStatus {
        let query = dictionary(query)
        let itemKey = key(query)
        guard values[itemKey] != nil else { return errSecItemNotFound }
        guard let data = dictionary(attributes)[kSecValueData as String] as? Data else {
            return errSecParam
        }
        values[itemKey] = data
        return errSecSuccess
    }

    func delete(_ query: CFDictionary) -> OSStatus {
        let query = dictionary(query)
        deletedQueries.append(query)
        return values.removeValue(forKey: key(query)) == nil ? errSecItemNotFound : errSecSuccess
    }
}

final class CapacitorSQLiteTests: XCTestCase {
    func testEcho() {
        let implementation = CapacitorSQLite(config: SqliteConfig())
        XCTAssertEqual(implementation.echo("Hello, World!"), "Hello, World!")
    }

    func testDatabaseSecretUsesRecoverableWhenUnlockedProtection() throws {
        let client = TestKeychainSecurityClient()
        let wrapper = KeychainWrapper(securityClient: client)

        try wrapper.storeGenericPasswordFor(
            account: databaseKeyAccount,
            service: "com.funmatter.knowpolis.database",
            password: "test-secret")

        let query = try XCTUnwrap(client.addedQueries.first)
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, databaseKeyAccount)
        XCTAssertEqual(
            query[kSecAttrService as String] as? String,
            "com.funmatter.knowpolis.database")
        XCTAssertEqual(query[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(
            query[kSecAttrAccessible as String] as? String,
            kSecAttrAccessibleWhenUnlocked as String)
    }

    func testMissingCurrentSecretDoesNotMigrateLegacyAccount() throws {
        let client = TestKeychainSecurityClient()
        client.seed(account: "CapacitorSQLitePlugin",
                    service: "unlockSecret",
                    password: "legacy-secret")
        let wrapper = KeychainWrapper(securityClient: client)
        let currentService = "com.funmatter.knowpolis.database"

        XCTAssertFalse(try UtilsSecret.isPassphrase(
            service: currentService,
            keychain: wrapper))
        XCTAssertNil(try UtilsSecret.getPassphrase(
            service: currentService,
            keychain: wrapper))
        XCTAssertTrue(client.matchedQueries.allSatisfy {
            $0[kSecAttrAccount as String] as? String == databaseKeyAccount
                && $0[kSecAttrService as String] as? String == currentService
        })
    }

    func testClearSecretDeletesExactKeychainItem() throws {
        let client = TestKeychainSecurityClient()
        let wrapper = KeychainWrapper(securityClient: client)
        let service = "com.funmatter.knowpolis.database"
        client.seed(account: databaseKeyAccount, service: service, password: "test-secret")

        try UtilsSecret.clearEncryptionSecret(
            prefix: service,
            databaseLocation: "Documents",
            keychain: wrapper)

        XCTAssertNil(try UtilsSecret.getPassphrase(service: service, keychain: wrapper))
        let query = try XCTUnwrap(client.deletedQueries.first)
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, databaseKeyAccount)
        XCTAssertEqual(query[kSecAttrService as String] as? String, service)
        XCTAssertEqual(query[kSecAttrSynchronizable as String] as? Bool, false)
    }
}
