import CryptoKit
import Foundation
import Security

func fail(_ message: String) -> Never {
    fputs("FAIL \(message)\n", stderr)
    exit(1)
}

func sepKey(permanent: Bool) -> SecKey {
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        .privateKeyUsage,
        &error
    ) else {
        fail("access control: \(String(describing: error))")
    }
    var privateAttrs: [String: Any] = [
        kSecAttrAccessControl as String: access,
        kSecAttrIsPermanent as String: permanent,
    ]
    if permanent {
        privateAttrs[kSecAttrLabel as String] = "spike-hardware-secret-agree"
    }
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: privateAttrs,
    ]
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

let sep = sepKey(permanent: false)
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

var persistError: Unmanaged<CFError>?
let access = SecAccessControlCreateWithFlags(
    nil,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    .privateKeyUsage,
    &persistError
)!
let permanentAttrs: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    kSecAttrKeySizeInBits as String: 256,
    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    kSecPrivateKeyAttrs as String: [
        kSecAttrAccessControl as String: access,
        kSecAttrIsPermanent as String: true,
        kSecAttrLabel as String: "spike-hardware-secret-agree",
    ],
]
if SecKeyCreateRandomKey(permanentAttrs as CFDictionary, &persistError) == nil {
    print("persist unsigned=failed \(persistError?.takeRetainedValue().localizedDescription ?? "unknown")")
} else {
    print("persist unsigned=succeeded")
}
print("PASS session-ecdh")
