import CryptoKit
import Foundation
import Security

func fail(_ message: String) -> Never {
    fputs("FAIL \(message)\n", stderr)
    exit(1)
}

let accessGroup = "3GZ9RHNYZM.io.identikey.desktop"
let keyLabel = "spike-hardware-secret-agree"

func sepKey(permanent: Bool, presence: Bool) -> SecKey {
    var error: Unmanaged<CFError>?
    var flags: SecAccessControlCreateFlags = .privateKeyUsage
    if presence { flags.insert(.userPresence) }
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        flags,
        &error
    ) else {
        fail("access control: \(String(describing: error))")
    }
    let privateAttrs: [String: Any] = [
        kSecAttrAccessControl as String: access,
        kSecAttrIsPermanent as String: permanent,
    ]
    var attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: privateAttrs,
    ]
    if permanent {
        // Label and access group are top-level, matching security-framework's
        // DefaultFileKeychain (omit kSecUseDataProtectionKeychain).
        attrs[kSecAttrLabel as String] = keyLabel
        attrs[kSecAttrAccessGroup as String] = accessGroup
        attrs[kSecPublicKeyAttrs as String] = [
            kSecAttrIsPermanent as String: true,
        ]
    }
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
        fail("SEP keygen permanent=\(permanent): \(String(describing: error?.takeRetainedValue()))")
    }
    return key
}

func externalPublic(_ key: SecKey) -> Data {
    guard let pub = SecKeyCopyPublicKey(key),
          let data = SecKeyCopyExternalRepresentation(pub, nil) as Data?
    else { fail("public export") }
    return data
}

func softwareKey(fromPublic data: Data) -> SecKey {
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(data as CFData, attrs as CFDictionary, &error) else {
        fail("import public: \(String(describing: error?.takeRetainedValue()))")
    }
    return key
}

func agree(_ privateKey: SecKey, peerPublic: SecKey) -> Data {
    var error: Unmanaged<CFError>?
    let params = [SecKeyKeyExchangeParameter.requestedSize.rawValue: 32] as CFDictionary
    guard let secret = SecKeyCopyKeyExchangeResult(
        privateKey,
        .ecdhKeyExchangeStandard,
        peerPublic,
        params,
        &error
    ) as Data? else {
        fail("agree: \(String(describing: error?.takeRetainedValue()))")
    }
    return secret
}

let sep = sepKey(permanent: false, presence: false)
let local = P256.KeyAgreement.PrivateKey()
let sepPub = externalPublic(sep)
let localPubData = local.publicKey.x963Representation
let localAsSec = softwareKey(fromPublic: localPubData)
let sepAsPeer = softwareKey(fromPublic: sepPub)

let fromSep = agree(sep, peerPublic: localAsSec)
let fromSoft = try! local.sharedSecretFromKeyAgreement(
    with: try! P256.KeyAgreement.PublicKey(x963Representation: sepPub)
)
let softData = fromSoft.withUnsafeBytes { Data($0) }
print("sep_len \(fromSep.count)")
print("soft_len \(softData.count)")
print("match \(fromSep == softData)")
if fromSep != softData { fail("SEP agreement != CryptoKit") }
let hashed = SHA256.hash(data: fromSep)
print("sha256 \(hashed.map { String(format: "%02x", $0) }.joined())")

// Drop a leftover spike key so a second run is not a duplicate-item failure.
let cleanup: [String: Any] = [
    kSecClass as String: kSecClassKey,
    kSecAttrLabel as String: keyLabel,
    kSecAttrAccessGroup as String: accessGroup,
]
SecItemDelete(cleanup as CFDictionary)

let presence = ProcessInfo.processInfo.environment["SPIKE_PRESENCE"] == "1"
print("persist presence=\(presence) group=\(accessGroup)")
let stored = sepKey(permanent: true, presence: presence)
let storedPub = externalPublic(stored)
let storedSoft = try! local.sharedSecretFromKeyAgreement(
    with: try! P256.KeyAgreement.PublicKey(x963Representation: storedPub)
)
let storedSoftData = storedSoft.withUnsafeBytes { Data($0) }
let again = agree(stored, peerPublic: localAsSec)
print("persist_len \(again.count)")
print("persist_match \(again == storedSoftData)")
if again != storedSoftData { fail("persisted SEP agreement != CryptoKit") }

let query: [String: Any] = [
    kSecClass as String: kSecClassKey,
    kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
    kSecAttrLabel as String: keyLabel,
    kSecAttrAccessGroup as String: accessGroup,
    kSecReturnRef as String: true,
]
var item: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &item)
print("reload_status \(status)")
guard status == errSecSuccess, let reloaded = item else {
    fail("reload persisted key: \(status)")
}
let fromDisk = agree(reloaded as! SecKey, peerPublic: localAsSec)
print("reload_match \(fromDisk == storedSoftData)")
if fromDisk != storedSoftData { fail("reloaded SEP agreement != CryptoKit") }
SecItemDelete(cleanup as CFDictionary)
print("PASS signed-persist-ecdh")
