//
//  KeychainServices.swift
//  Plugin
//
//  Created by  Quéau Jean Pierre on 04/05/2021.
//  Copyright © 2021 Max Lynch. All rights reserved.
//  Copyright (c) 2020 Razeware LLC

import Foundation
import Security

struct KeychainWrapperError: LocalizedError {
    var message: String?
    var type: KeychainErrorType

    enum KeychainErrorType {
        case badData
        case servicesError
        case itemNotFound
        case unableToConvertToString
    }

    init(status: OSStatus, type: KeychainErrorType) {
        self.type = type
        if let errorMessage = SecCopyErrorMessageString(status, nil) {
            self.message = String(errorMessage)
        } else {
            self.message = "Status Code: \(status)"
        }
    }

    init(type: KeychainErrorType) {
        self.type = type
    }

    init(message: String, type: KeychainErrorType) {
        self.message = message
        self.type = type
    }

    var errorDescription: String? {
        return message ?? "Keychain operation failed"
    }
}

protocol KeychainSecurityClient {
    func add(_ query: CFDictionary) -> OSStatus
    func copyMatching(_ query: CFDictionary,
                      result: UnsafeMutablePointer<CFTypeRef?>) -> OSStatus
    func update(_ query: CFDictionary, attributes: CFDictionary) -> OSStatus
    func delete(_ query: CFDictionary) -> OSStatus
}

struct SystemKeychainSecurityClient: KeychainSecurityClient {
    func add(_ query: CFDictionary) -> OSStatus {
        SecItemAdd(query, nil)
    }

    func copyMatching(_ query: CFDictionary,
                      result: UnsafeMutablePointer<CFTypeRef?>) -> OSStatus {
        SecItemCopyMatching(query, result)
    }

    func update(_ query: CFDictionary, attributes: CFDictionary) -> OSStatus {
        SecItemUpdate(query, attributes)
    }

    func delete(_ query: CFDictionary) -> OSStatus {
        SecItemDelete(query)
    }
}

final class KeychainWrapper {
    private let securityClient: KeychainSecurityClient

    init(securityClient: KeychainSecurityClient = SystemKeychainSecurityClient()) {
        self.securityClient = securityClient
    }

    private func identityQuery(account: String, service: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false
        ]
    }

    func storeGenericPasswordFor(
        account: String,
        service: String,
        password: String
    ) throws {
        guard !password.isEmpty,
              let passwordData = password.data(using: .utf8) else {
            throw KeychainWrapperError(type: .badData)
        }

        var query = identityQuery(account: account, service: service)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
        query[kSecValueData as String] = passwordData

        let status = securityClient.add(query as CFDictionary)
        switch status {
        case errSecSuccess:
            return
        case errSecDuplicateItem:
            try updateGenericPasswordFor(
                account: account,
                service: service,
                password: password)
        default:
            throw KeychainWrapperError(status: status, type: .servicesError)
        }
    }

    func getGenericPasswordFor(account: String, service: String) throws -> String {
        var query = identityQuery(account: account, service: service)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnData as String] = true

        var item: CFTypeRef?
        let status = securityClient.copyMatching(query as CFDictionary,
                                                 result: &item)
        guard status != errSecItemNotFound else {
            throw KeychainWrapperError(type: .itemNotFound)
        }
        guard status == errSecSuccess else {
            throw KeychainWrapperError(status: status, type: .servicesError)
        }
        guard let valueData = item as? Data,
              let value = String(data: valueData, encoding: .utf8) else {
            throw KeychainWrapperError(type: .unableToConvertToString)
        }
        return value
    }

    func updateGenericPasswordFor(
        account: String,
        service: String,
        password: String
    ) throws {
        guard !password.isEmpty,
              let passwordData = password.data(using: .utf8) else {
            throw KeychainWrapperError(type: .badData)
        }

        let attributes: [String: Any] = [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked,
            kSecValueData as String: passwordData
        ]
        let status = securityClient.update(
            identityQuery(account: account, service: service) as CFDictionary,
            attributes: attributes as CFDictionary)
        guard status != errSecItemNotFound else {
            throw KeychainWrapperError(
                message: "Matching Item Not Found",
                type: .itemNotFound)
        }
        guard status == errSecSuccess else {
            throw KeychainWrapperError(status: status, type: .servicesError)
        }
    }

    func deleteGenericPasswordFor(account: String, service: String) throws {
        let status = securityClient.delete(
            identityQuery(account: account, service: service) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainWrapperError(status: status, type: .servicesError)
        }
    }
}
