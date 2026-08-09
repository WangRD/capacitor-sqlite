# Knowpolis controlled fork

This branch is based on upstream tag `v8.1.0` and exists only to enforce the
Knowpolis iOS database-key contract. It must remain pinned by immutable commit
SHA in the application repository.

## Security contract

- Keychain service is supplied by `iosKeychainPrefix` and is fixed by the app
  to `com.funmatter.knowpolis.database`.
- Keychain account is fixed to `database-key.v1`.
- Database keys use `kSecAttrAccessibleWhenUnlocked` and explicitly set
  `kSecAttrSynchronizable` to `false`.
- Only `errSecItemNotFound` is interpreted as an absent key. Every other
  Security framework or decoding error is propagated and blocks database use.
- The plugin does not discover or migrate the historical
  `CapacitorSQLitePlugin` Keychain item.
- Deletion targets the exact service/account pair through a dedicated delete
  operation; an empty password is never interpreted as a delete command.

## Maintenance rules

- Do not use `patch-package` or edit installed `node_modules`.
- Do not merge upstream releases into this branch. Rebase the security changes
  onto a reviewed upstream tag in a new branch and repeat all gates.
- Run the JavaScript build on every change.
- Keep the standard npm `prepare` lifecycle so installs from an immutable Git
  commit build the ignored `dist` artifacts instead of requiring app-side path
  mappings or checked-in generated files.
- Before updating the application pin, run SwiftLint and the `PluginTests`
  scheme on the supported macOS/Xcode toolchain and retain the test result.
- Verify the final behavior on an iPhone, including locked-device access,
  encrypted backup/restore, missing-key blocking, and full local-data deletion.
