//! Browser-approval payload (`identikey-browser-approval-v1`).
//!
//! The signed bytes are `dcbor(["identikey-auth/v1", "browser-approval", transcript])`.
//! A Challenge signature is a different second element and does not verify here.

use dcbor::{CBORCase, Map, CBOR};

use crate::algorithm::PqAlg;
use crate::challenge::CONTEXT;
use crate::error::{AuthError, Result};
use crate::key::{ClassicalPublicKey, ClassicalSignature, PqPublicKey, PqSignature};
use crate::signer::verify_pq;
use crate::signer::{verify_classical, Signer};
#[cfg(test)]
use crate::signer::SoftwareSigner;

pub const PURPOSE_BROWSER_APPROVAL: &str = "browser-approval";
pub const PURPOSE_FIRST_PARTY: &str = "first-party-session";
pub const PURPOSE_OIDC: &str = "oidc-authorization";
pub const MODE_LOCAL: &str = "local";
/// `exp - iat` is at most this many seconds.
pub const MAX_WINDOW_SECS: u64 = 300;
/// A transcript larger than this is refused before any decode.
pub const MAX_TRANSCRIPT_BYTES: usize = 16384;
/// `iss` and every other text field, in bytes of UTF-8.
pub const MAX_TEXT_LEN: usize = 2048;
/// Transcript map, then the key or `oidc` map, then a scalar. Deeper input
/// is refused before `dcbor` recurses.
const MAX_CBOR_DEPTH: usize = 3;
/// JSON numbers cannot carry a larger integer. `iat` and `exp` stay under it.
const MAX_SAFE_UINT: u64 = (1 << 53) - 1;

/// OIDC fields present only when the transcript purpose is `oidc-authorization`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcFields {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub rp_state: Option<[u8; 32]>,
}

/// What the approval is for. `mode` is always `local` on a value of this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalUse {
    FirstPartySession,
    OidcAuthorization(OidcFields),
}

/// Canonical approval transcript. The issuer fixes every field except
/// `xid`, `ast`, and `key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalTranscript {
    pub issuer: String,
    pub use_for: ApprovalUse,
    pub request_id: [u8; 16],
    pub server_random: [u8; 32],
    pub ticket_id: [u8; 16],
    pub bind: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub xid: [u8; 32],
    pub authority_state: [u8; 32],
    pub key: ApprovalPublicKey,
}

/// The one operational key that signs. ML-DSA-44 and ML-DSA-65 are not
/// approval algorithms. ML-DSA-87 is the native-identity parameter set:
/// a 2,592-byte key and a 4,627-byte signature, FIPS 204 pure, empty context.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ApprovalPublicKey {
    Classical(ClassicalPublicKey),
    MlDsa87([u8; ML_DSA_87_PK]),
}

pub const ML_DSA_87_PK: usize = 2592;
pub const ML_DSA_87_SIG: usize = 4627;

/// One signature. The algorithm is the transcript key's algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalSignature {
    Classical(ClassicalSignature),
    MlDsa87(Vec<u8>),
}

impl ApprovalPublicKey {
    pub fn alg_tag(&self) -> &'static str {
        match self {
            Self::Classical(key) => key.alg.tag(),
            Self::MlDsa87(_) => "ml-dsa-87",
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Classical(key) => &key.bytes,
            Self::MlDsa87(key) => key,
        }
    }

    pub fn classical(&self) -> Option<&ClassicalPublicKey> {
        match self {
            Self::Classical(key) => Some(key),
            Self::MlDsa87(_) => None,
        }
    }

    /// dCBOR `{ "alg": tstr, "key": bstr }`. These bytes are the key identity.
    pub fn to_cbor(&self) -> CBOR {
        let mut map = Map::new();
        map.insert("alg", self.alg_tag());
        map.insert("key", CBOR::to_byte_string(self.bytes()));
        CBOR::from(map)
    }

    pub fn encoded(&self) -> Vec<u8> {
        self.to_cbor().to_cbor_data()
    }

    pub fn from_cbor(v: &CBOR) -> Result<Self> {
        let keys = map_keys(v)?;
        exact_keys(&keys, &["alg", "key"])?;
        let alg = text(get(v, "alg")?)?;
        let bytes = get(v, "key")?
            .as_byte_string()
            .ok_or(AuthError::BrowserApproval("key"))?;
        match alg {
            "ed25519" => {
                if bytes.len() != 32 {
                    return Err(AuthError::BrowserApproval("key-length"));
                }
                Ok(Self::Classical(ClassicalPublicKey {
                    alg: crate::ClassicalAlg::Ed25519,
                    bytes: bytes.to_vec(),
                }))
            }
            "p256" => {
                if bytes.len() != 33 || (bytes[0] != 0x02 && bytes[0] != 0x03) {
                    return Err(AuthError::BrowserApproval("key-length"));
                }
                Ok(Self::Classical(ClassicalPublicKey {
                    alg: crate::ClassicalAlg::P256,
                    bytes: bytes.to_vec(),
                }))
            }
            "ml-dsa-87" => {
                let key: [u8; ML_DSA_87_PK] = bytes
                    .try_into()
                    .map_err(|_| AuthError::BrowserApproval("ml-dsa-87-key"))?;
                Ok(Self::MlDsa87(key))
            }
            _ => Err(AuthError::BrowserApproval("key-alg")),
        }
    }
}

impl ApprovalSignature {
    pub fn alg_tag(&self) -> &'static str {
        match self {
            Self::Classical(sig) => sig.alg.tag(),
            Self::MlDsa87(_) => "ml-dsa-87",
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Classical(sig) => &sig.bytes,
            Self::MlDsa87(sig) => sig,
        }
    }
}

impl ApprovalTranscript {
    pub fn to_cbor(&self) -> CBOR {
        let mut map = Map::new();
        map.insert("v", 1);
        map.insert("iss", self.issuer.as_str());
        map.insert("purpose", self.purpose_text());
        map.insert("mode", MODE_LOCAL);
        map.insert("req", CBOR::to_byte_string(self.request_id));
        map.insert("srv", CBOR::to_byte_string(self.server_random));
        map.insert("tkt", CBOR::to_byte_string(self.ticket_id));
        map.insert("bind", CBOR::to_byte_string(self.bind));
        map.insert("iat", self.issued_at);
        map.insert("exp", self.expires_at);
        map.insert("xid", CBOR::to_byte_string(self.xid));
        map.insert("ast", CBOR::to_byte_string(self.authority_state));
        map.insert("key", self.key.to_cbor());
        if let ApprovalUse::OidcAuthorization(oidc) = &self.use_for {
            map.insert("oidc", oidc.to_cbor());
        }
        CBOR::from(map)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_cbor().to_cbor_data()
    }

    /// Decode one dCBOR transcript. `dcbor` must accept the bytes, and
    /// re-encoding that value must be those same bytes. Unknown keys, a
    /// non-local mode, and a window longer than [`MAX_WINDOW_SECS`] are
    /// rejected.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_TRANSCRIPT_BYTES {
            return Err(AuthError::BrowserApproval("size"));
        }
        if !shallow_and_complete(data) {
            return Err(AuthError::BrowserApproval("depth"));
        }
        let v = CBOR::try_from_data(data).map_err(|_| AuthError::BrowserApproval("cbor"))?;
        if v.to_cbor_data() != data {
            return Err(AuthError::BrowserApproval("not canonical"));
        }
        let parsed = Self::from_cbor(&v)?;
        if parsed.to_bytes() != data {
            return Err(AuthError::BrowserApproval("not canonical"));
        }
        Ok(parsed)
    }

    fn purpose_text(&self) -> &'static str {
        match self.use_for {
            ApprovalUse::FirstPartySession => PURPOSE_FIRST_PARTY,
            ApprovalUse::OidcAuthorization(_) => PURPOSE_OIDC,
        }
    }

    fn from_cbor(v: &CBOR) -> Result<Self> {
        let version = uint(get(v, "v")?)?;
        if version != 1 {
            return Err(AuthError::BrowserApproval("version"));
        }
        let keys = map_keys(v)?;
        let purpose = text(get(v, "purpose")?)?;
        let expect: &[&str] = match purpose {
            PURPOSE_FIRST_PARTY => &[
                "ast", "bind", "exp", "iat", "iss", "key", "mode", "purpose", "req", "srv", "tkt",
                "v", "xid",
            ],
            PURPOSE_OIDC => &[
                "ast", "bind", "exp", "iat", "iss", "key", "mode", "oidc", "purpose", "req", "srv",
                "tkt", "v", "xid",
            ],
            _ => return Err(AuthError::BrowserApproval("purpose")),
        };
        exact_keys(&keys, expect)?;
        if text(get(v, "mode")?)? != MODE_LOCAL {
            return Err(AuthError::BrowserApproval("mode"));
        }
        let issued_at = safe_uint(get(v, "iat")?)?;
        let expires_at = safe_uint(get(v, "exp")?)?;
        if expires_at < issued_at || expires_at - issued_at > MAX_WINDOW_SECS {
            return Err(AuthError::BrowserApproval("window"));
        }
        let use_for = match purpose {
            PURPOSE_FIRST_PARTY => ApprovalUse::FirstPartySession,
            PURPOSE_OIDC => ApprovalUse::OidcAuthorization(OidcFields::from_cbor(get(v, "oidc")?)?),
            _ => return Err(AuthError::BrowserApproval("purpose")),
        };
        Ok(Self {
            issuer: bounded_text(get(v, "iss")?)?.to_string(),
            use_for,
            request_id: arr16(get(v, "req")?)?,
            server_random: arr32(get(v, "srv")?)?,
            ticket_id: arr16(get(v, "tkt")?)?,
            bind: arr32(get(v, "bind")?)?,
            issued_at,
            expires_at,
            xid: arr32(get(v, "xid")?)?,
            authority_state: arr32(get(v, "ast")?)?,
            key: ApprovalPublicKey::from_cbor(get(v, "key")?)?,
        })
    }
}

impl OidcFields {
    fn to_cbor(&self) -> CBOR {
        let mut map = Map::new();
        map.insert("client_id", self.client_id.as_str());
        map.insert("redirect_uri", self.redirect_uri.as_str());
        map.insert("code_challenge", self.code_challenge.as_str());
        map.insert("scope", self.scope.as_str());
        if let Some(nonce) = &self.nonce {
            map.insert("nonce", nonce.as_str());
        }
        if let Some(state) = &self.rp_state {
            map.insert("rp_state", CBOR::to_byte_string(state.as_slice()));
        }
        CBOR::from(map)
    }

    fn from_cbor(v: &CBOR) -> Result<Self> {
        let keys = map_keys(v)?;
        for k in &keys {
            match k.as_str() {
                "client_id" | "redirect_uri" | "code_challenge" | "scope" | "nonce"
                | "rp_state" => {}
                _ => return Err(AuthError::BrowserApproval("oidc-key")),
            }
        }
        for req in ["client_id", "redirect_uri", "code_challenge", "scope"] {
            if !keys.iter().any(|k| k == req) {
                return Err(AuthError::BrowserApproval("oidc-key"));
            }
        }
        let rp_state = match lookup(v, "rp_state") {
            None => None,
            Some(b) => Some(arr32(b)?),
        };
        let nonce = match lookup(v, "nonce") {
            None => None,
            Some(t) => Some(bounded_text(t)?.to_string()),
        };
        Ok(Self {
            client_id: bounded_text(get(v, "client_id")?)?.to_string(),
            redirect_uri: bounded_text(get(v, "redirect_uri")?)?.to_string(),
            code_challenge: bounded_text(get(v, "code_challenge")?)?.to_string(),
            scope: bounded_text(get(v, "scope")?)?.to_string(),
            nonce,
            rp_state,
        })
    }
}

/// The bytes that will be signed. Refuses a transcript this decoder would
/// reject, including one whose encoder rewrote the text.
fn signed_bytes(transcript: &ApprovalTranscript) -> Result<Vec<u8>> {
    let canonical = transcript.to_bytes();
    let decoded = ApprovalTranscript::from_bytes(&canonical)?;
    if decoded != *transcript {
        return Err(AuthError::BrowserApproval("not canonical"));
    }
    Ok(canonical)
}

/// `dcbor([CONTEXT, "browser-approval", bstr(transcript bytes)])`.
pub fn approval_payload(transcript_bytes: &[u8]) -> Vec<u8> {
    CBOR::from(vec![
        CBOR::from(CONTEXT),
        CBOR::from(PURPOSE_BROWSER_APPROVAL),
        CBOR::to_byte_string(transcript_bytes),
    ])
    .to_cbor_data()
}

/// Return the transcript byte string inside a payload. The third element
/// must be a byte string. A transcript map in that position is rejected.
/// The payload itself must re-encode to the same bytes.
pub fn transcript_bytes_from_payload(payload: &[u8]) -> Result<Vec<u8>> {
    let v = CBOR::try_from_data(payload).map_err(|_| AuthError::BrowserApproval("payload"))?;
    if v.to_cbor_data() != payload {
        return Err(AuthError::BrowserApproval("not canonical"));
    }
    let Some(items) = v.as_array() else {
        return Err(AuthError::BrowserApproval("payload"));
    };
    if items.len() != 3 {
        return Err(AuthError::BrowserApproval("payload"));
    }
    if items[0].as_text() != Some(CONTEXT) || items[1].as_text() != Some(PURPOSE_BROWSER_APPROVAL) {
        return Err(AuthError::BrowserApproval("payload"));
    }
    items[2]
        .as_byte_string()
        .map(|b| b.to_vec())
        .ok_or(AuthError::BrowserApproval("payload-not-bytes"))
}

/// Sign `transcript` with the operational classical key. The transcript's
/// `key` must already be that operational public key.
pub fn sign_approval(
    signer: &dyn Signer,
    transcript: &ApprovalTranscript,
) -> Result<ApprovalSignature> {
    let ApprovalPublicKey::Classical(key) = &transcript.key else {
        return Err(AuthError::BrowserApproval("key"));
    };
    if key != &signer.classical_public_key() {
        return Err(AuthError::BrowserApproval("key"));
    }
    let canonical = signed_bytes(transcript)?;
    let payload = approval_payload(&canonical);
    let mut sig = signer.sign_classical(&payload)?;
    if sig.alg == crate::ClassicalAlg::P256 {
        let parsed = p256::ecdsa::Signature::from_slice(&sig.bytes)
            .map_err(|_| AuthError::BrowserApproval("sig"))?;
        if let Some(low) = parsed.normalize_s() {
            sig.bytes = low.to_bytes().to_vec();
        }
    }
    Ok(ApprovalSignature::Classical(sig))
}

/// Sign with an ML-DSA-87 operational key. The signature is FIPS 204 pure
/// ML-DSA over the payload, context empty, the same construction native
/// identity and recrypt use for this parameter set. There is no second
/// signature. The transcript key must be this public key.
pub fn sign_approval_ml_dsa87(
    secret: &fips204::ml_dsa_87::PrivateKey,
    transcript: &ApprovalTranscript,
) -> Result<ApprovalSignature> {
    let ApprovalPublicKey::MlDsa87(key) = &transcript.key else {
        return Err(AuthError::BrowserApproval("key"));
    };
    use fips204::traits::{SerDes as _, Signer as _};
    let derived = secret.get_public_key().into_bytes();
    if key != &derived {
        return Err(AuthError::BrowserApproval("key"));
    }
    let canonical = signed_bytes(transcript)?;
    let payload = approval_payload(&canonical);
    let sig = secret
        .try_sign(&payload, &[])
        .map_err(|e| AuthError::Backend(format!("ml-dsa-87 sign: {e}")))?;
    Ok(ApprovalSignature::MlDsa87(sig.to_vec()))
}

/// Verify one signature over the browser-approval payload.
/// The public key is the one inside the transcript. A signature made for
/// a Challenge does not verify. ML-DSA-44 and ML-DSA-65 do not decode.
pub fn verify_approval(
    transcript_bytes: &[u8],
    signature: &ApprovalSignature,
) -> Result<ApprovalTranscript> {
    let transcript = ApprovalTranscript::from_bytes(transcript_bytes)?;
    let payload = approval_payload(transcript_bytes);
    match (&transcript.key, signature) {
        (ApprovalPublicKey::Classical(key), ApprovalSignature::Classical(sig)) => {
            if key.alg == crate::ClassicalAlg::P256 {
                p256_low_s(sig)?;
            }
            verify_classical(key, &payload, sig)?;
        }
        (ApprovalPublicKey::MlDsa87(key), ApprovalSignature::MlDsa87(sig)) => {
            if sig.len() != ML_DSA_87_SIG {
                return Err(AuthError::BrowserApproval("ml-dsa-87-sig"));
            }
            verify_pq(
                &PqPublicKey {
                    alg: PqAlg::MlDsa87,
                    bytes: key.to_vec(),
                },
                &payload,
                &PqSignature {
                    alg: PqAlg::MlDsa87,
                    bytes: sig.clone(),
                },
            )?;
        }
        _ => return Err(AuthError::BadSignature),
    }
    Ok(transcript)
}

fn map_keys(v: &CBOR) -> Result<Vec<String>> {
    let Some(map) = v.as_map() else {
        return Err(AuthError::BrowserApproval("map"));
    };
    let mut keys = Vec::new();
    for (k, _) in map.iter() {
        let Some(text) = k.as_text() else {
            return Err(AuthError::BrowserApproval("key"));
        };
        keys.push(text.to_string());
    }
    Ok(keys)
}

fn lookup<'a>(v: &'a CBOR, name: &str) -> Option<&'a CBOR> {
    let map = v.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

fn get<'a>(v: &'a CBOR, name: &str) -> Result<&'a CBOR> {
    lookup(v, name).ok_or(AuthError::BrowserApproval("missing"))
}

fn text(v: &CBOR) -> Result<&str> {
    v.as_text().ok_or(AuthError::BrowserApproval("text"))
}

fn bounded_text(v: &CBOR) -> Result<&str> {
    let t = text(v)?;
    if t.len() > MAX_TEXT_LEN {
        return Err(AuthError::BrowserApproval("text-length"));
    }
    Ok(t)
}

fn uint(v: &CBOR) -> Result<u64> {
    match v.as_case() {
        CBORCase::Unsigned(n) => Ok(*n),
        _ => Err(AuthError::BrowserApproval("uint")),
    }
}

fn safe_uint(v: &CBOR) -> Result<u64> {
    let n = uint(v)?;
    if n > MAX_SAFE_UINT {
        return Err(AuthError::BrowserApproval("uint"));
    }
    Ok(n)
}

fn p256_low_s(sig: &ClassicalSignature) -> Result<()> {
    let parsed = p256::ecdsa::Signature::from_slice(&sig.bytes)
        .map_err(|_| AuthError::BrowserApproval("sig"))?;
    if parsed.normalize_s().is_some() {
        return Err(AuthError::BrowserApproval("high-s"));
    }
    Ok(())
}

/// Lengths fit, one top-level item, nesting no deeper than [`MAX_CBOR_DEPTH`].
/// Non-recursive so a nest of arrays cannot overflow the stack.
fn shallow_and_complete(data: &[u8]) -> bool {
    let mut open: Vec<u64> = Vec::new();
    let mut pos: usize = 0;
    let mut top_read = false;
    loop {
        match open.last_mut() {
            None if top_read => break,
            None => top_read = true,
            Some(0) => {
                open.pop();
                continue;
            }
            Some(n) => *n = n.saturating_sub(1),
        }
        let Some(&initial) = data.get(pos) else {
            return false;
        };
        let major = initial >> 5;
        let info = initial & 0x1f;
        let width: usize = match info {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return false,
        };
        let Some(start) = pos.checked_add(1) else {
            return false;
        };
        let Some(end) = start.checked_add(width) else {
            return false;
        };
        let arg = if width == 0 {
            u64::from(info)
        } else {
            let Some(bytes) = data.get(start..end) else {
                return false;
            };
            bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
        };
        pos = end;
        match major {
            2 | 3 => {
                let Ok(len) = usize::try_from(arg) else {
                    return false;
                };
                let Some(next) = pos.checked_add(len) else {
                    return false;
                };
                if next > data.len() {
                    return false;
                }
                pos = next;
            }
            4 => open.push(arg),
            5 => {
                let Some(items) = arg.checked_mul(2) else {
                    return false;
                };
                open.push(items);
            }
            6 => open.push(1),
            _ => {}
        }
        if open.len() > MAX_CBOR_DEPTH {
            return false;
        }
        let left = data.len().saturating_sub(pos);
        if open.iter().any(|n| *n > left as u64) {
            return false;
        }
    }
    pos == data.len()
}

fn exact_keys(got: &[String], expect_sorted: &[&str]) -> Result<()> {
    let mut got_sorted: Vec<&str> = got.iter().map(|s| s.as_str()).collect();
    got_sorted.sort_unstable();
    if got_sorted.as_slice() != expect_sorted {
        return Err(AuthError::BrowserApproval("unknown-key"));
    }
    Ok(())
}

fn arr16(v: &CBOR) -> Result<[u8; 16]> {
    let b = v
        .as_byte_string()
        .ok_or(AuthError::BrowserApproval("length"))?;
    b.try_into()
        .map_err(|_| AuthError::BrowserApproval("length"))
}

fn arr32(v: &CBOR) -> Result<[u8; 32]> {
    let b = v
        .as_byte_string()
        .ok_or(AuthError::BrowserApproval("length"))?;
    b.try_into()
        .map_err(|_| AuthError::BrowserApproval("length"))
}

#[cfg(test)]
/// A payload whose third element is the transcript map, not its bytes.
fn embedded_map_payload(transcript: &ApprovalTranscript) -> Vec<u8> {
    CBOR::from(vec![
        CBOR::from(CONTEXT),
        CBOR::from(PURPOSE_BROWSER_APPROVAL),
        transcript.to_cbor(),
    ])
    .to_cbor_data()
}

#[cfg(test)]
fn sample_transcript(key: ClassicalPublicKey, use_for: ApprovalUse) -> ApprovalTranscript {
    sample_approval(ApprovalPublicKey::Classical(key), use_for)
}

#[cfg(test)]
fn sample_approval(key: ApprovalPublicKey, use_for: ApprovalUse) -> ApprovalTranscript {
    ApprovalTranscript {
        issuer: "https://auth.identikey.me".into(),
        use_for,
        request_id: [0x01; 16],
        server_random: [0x02; 32],
        ticket_id: [0x03; 16],
        bind: [0x04; 32],
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_120,
        xid: [0x11; 32],
        authority_state: [0x22; 32],
        key,
    }
}

#[cfg(test)]
/// The committed vector document. Fixed seeds. P-256 uses RFC 6979.
/// ML-DSA-87 uses `keygen_from_seed` and `try_sign_with_seed`.
/// Not part of the library API: the loader lives in this crate's tests.
#[allow(clippy::vec_init_then_push)]
fn vector_document() -> String {
    let ed_seed = blake3::derive_key("identikey-browser-approval-v1 ed25519", b"vector");
    let p_seed = blake3::derive_key("identikey-browser-approval-v1 p256", b"vector");
    let ml_seed = [0x87u8; 32];
    let ml_sign_seed = [0x5au8; 32];
    let ed = SoftwareSigner::from_ed25519_seed(ed_seed);
    let p256 = SoftwareSigner::from_p256_seed(p_seed).expect("vector p256 scalar");
    let first = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
    let oidc_fields = OidcFields {
        client_id: "rp.example".into(),
        redirect_uri: "https://rp.example/cb".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        scope: "openid".into(),
        nonce: Some("n-1".into()),
        rp_state: Some([0x33; 32]),
    };
    let oidc = sample_transcript(
        p256.classical_public_key(),
        ApprovalUse::OidcAuthorization(oidc_fields.clone()),
    );
    let oidc_plain = sample_transcript(
        p256.classical_public_key(),
        ApprovalUse::OidcAuthorization(OidcFields {
            nonce: None,
            rp_state: None,
            ..oidc_fields
        }),
    );
    let mut window = first.clone();
    window.expires_at = window.issued_at + MAX_WINDOW_SECS;
    let ed_sig = sign_approval(&ed, &first).expect("ed25519");
    let p_sig = sign_approval(&p256, &oidc).expect("p256");
    let plain_sig = sign_approval(&p256, &oidc_plain).expect("p256 plain");
    let window_sig = sign_approval(&ed, &window).expect("window");
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    let (ml_pk, ml_sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&ml_seed);
    let ml = sample_approval(
        ApprovalPublicKey::MlDsa87(ml_pk.into_bytes()),
        ApprovalUse::FirstPartySession,
    );
    let ml_payload = approval_payload(&ml.to_bytes());
    let ml_raw = ml_sk
        .try_sign_with_seed(&ml_sign_seed, &ml_payload, &[])
        .expect("ml-dsa-87");
    let ml_sig = ApprovalSignature::MlDsa87(ml_raw.to_vec());

    let mut cases: Vec<String> = Vec::new();
    cases.push(ok_case("first-party-ed25519", &first.to_bytes(), &ed_sig));
    cases.push(ok_case("oidc-p256", &oidc.to_bytes(), &p_sig));
    cases.push(ok_case(
        "oidc-p256-no-nonce-no-rp-state",
        &oidc_plain.to_bytes(),
        &plain_sig,
    ));
    cases.push(ok_case("window-300", &window.to_bytes(), &window_sig));
    cases.push(ok_case("ml-dsa-87", &ml.to_bytes(), &ml_sig));

    let mut long = first.clone();
    long.expires_at = long.issued_at + MAX_WINDOW_SECS + 1;
    cases.push(reject_transcript("window-301", &long.to_bytes()));
    long.expires_at = long.issued_at - 1;
    cases.push(reject_transcript("exp-before-iat", &long.to_bytes()));
    cases.push(reject_transcript(
        "mode-remote-rejected",
        &rewrite_mode_remote(&first.to_bytes()),
    ));
    cases.push(reject_transcript(
        "unknown-top-level-key",
        &map_with(&first.to_bytes(), |m| {
            m.insert("extra", 1);
        }),
    ));
    cases.push(reject_transcript(
        "first-party-with-oidc",
        &map_with(&first.to_bytes(), |m| {
            m.insert("oidc", oidc_fields_cbor());
        }),
    ));
    cases.push(reject_transcript(
        "oidc-without-oidc-map",
        &map_without(&oidc.to_bytes(), "oidc"),
    ));
    cases.push(reject_transcript(
        "unknown-oidc-key",
        &map_with(&oidc.to_bytes(), |m| {
            let mut oidc_map = map_entry(m, "oidc").as_map().unwrap().clone();
            oidc_map.insert("extra", 1);
            m.insert("oidc", CBOR::from(oidc_map));
        }),
    ));
    cases.push(reject_transcript(
        "missing-oidc-scope",
        &map_with(&oidc.to_bytes(), |m| {
            let mut oidc_map = Map::new();
            for (k, v) in map_entry(m, "oidc").as_map().unwrap().iter() {
                if k.as_text() != Some("scope") {
                    oidc_map.insert(k.clone(), v.clone());
                }
            }
            m.insert("oidc", CBOR::from(oidc_map));
        }),
    ));
    for (name, field, len) in [
        ("req-len-15", "req", 15usize),
        ("srv-len-31", "srv", 31),
        ("tkt-len-17", "tkt", 17),
        ("bind-len-31", "bind", 31),
        ("xid-len-31", "xid", 31),
        ("ast-len-31", "ast", 31),
    ] {
        cases.push(reject_transcript(
            name,
            &map_with(&first.to_bytes(), |m| {
                m.insert(field, CBOR::to_byte_string(vec![0xab; len]));
            }),
        ));
    }
    cases.push(reject_transcript(
        "rp-state-len-16",
        &map_with(&oidc.to_bytes(), |m| {
            let mut oidc_map = Map::new();
            for (k, v) in map_entry(m, "oidc").as_map().unwrap().iter() {
                if k.as_text() == Some("rp_state") {
                    oidc_map.insert(k.clone(), CBOR::to_byte_string(vec![0x33; 16]));
                } else {
                    oidc_map.insert(k.clone(), v.clone());
                }
            }
            m.insert("oidc", CBOR::from(oidc_map));
        }),
    ));
    cases.push(reject_transcript(
        "version-2",
        &map_with(&first.to_bytes(), |m| {
            m.insert("v", 2);
        }),
    ));
    cases.push(reject_transcript(
        "unknown-purpose",
        &map_with(&first.to_bytes(), |m| {
            m.insert("purpose", "nope");
        }),
    ));
    let base = first.to_bytes();
    cases.push(reject_transcript("non-minimal-integer", &widen_small_int(&base, b"v")));
    cases.push(reject_transcript("unsorted-keys", &swap_first_pairs(&base)));
    cases.push(reject_transcript("duplicate-key", &duplicate_key(&base, b"iss")));
    cases.push(reject_transcript("indefinite-map", &indefinite_map(&base)));
    cases.push(reject_transcript(
        "non-nfc-iss",
        &replace_text(&base, b"iss", "e\u{0301}"),
    ));
    cases.push(reject_transcript("nested-key", &wrap_key_value(&base)));
    let mut wide = oidc.clone();
    if let ApprovalUse::OidcAuthorization(fields) = &mut wide.use_for {
        let fill = |c: char| c.to_string().repeat(MAX_TEXT_LEN);
        fields.client_id = fill('c');
        fields.redirect_uri = fill('r');
        fields.scope = fill('s');
        fields.nonce = Some(fill('n'));
    }
    let wide_bytes = wide.to_bytes();
    assert!(
        wide_bytes.len() <= MAX_TRANSCRIPT_BYTES,
        "field limits must fit, got {}",
        wide_bytes.len()
    );
    let wide_sig = sign_approval(&p256, &wide).expect("wide");
    cases.push(ok_case("oidc-text-at-field-limit", &wide_bytes, &wide_sig));
    cases.push(reject_transcript(
        "oversize",
        &text_of_total_len(&base, MAX_TRANSCRIPT_BYTES + 1),
    ));
    let mut trailing = base.clone();
    trailing.push(0x00);
    cases.push(reject_transcript("trailing-byte", &trailing));
    cases.push(reject_transcript(
        "ed25519-key-len-0",
        &key_len_case(&first.to_bytes(), "ed25519", &[]),
    ));
    cases.push(reject_transcript(
        "ed25519-key-len-31",
        &key_len_case(&first.to_bytes(), "ed25519", &[0x11; 31]),
    ));
    cases.push(reject_transcript(
        "ed25519-key-len-4096",
        &key_len_case(&first.to_bytes(), "ed25519", &[0x11; 4096]),
    ));
    let uncompressed = p256::ecdsa::SigningKey::from_bytes((&p_seed).into())
        .expect("p256")
        .verifying_key()
        .to_encoded_point(false);
    cases.push(reject_transcript(
        "p256-uncompressed",
        &key_len_case(&first.to_bytes(), "p256", uncompressed.as_bytes()),
    ));
    let mut hybrid = vec![0x04u8; 33];
    hybrid[1..].copy_from_slice(&[0x11; 32]);
    cases.push(reject_transcript(
        "p256-key-leading-04",
        &key_len_case(&first.to_bytes(), "p256", &hybrid),
    ));
    cases.push(reject_transcript(
        "ml-dsa-65-rejected",
        &key_len_case(&first.to_bytes(), "ml-dsa-65", &[1u8; 1952]),
    ));
    cases.push(reject_transcript(
        "iss-too-long",
        &map_with(&first.to_bytes(), |m| {
            m.insert("iss", "i".repeat(MAX_TEXT_LEN + 1).as_str());
        }),
    ));

    let challenge_sig = ed
        .sign_classical(&crate::challenge::signing_payload(&first.to_bytes()))
        .expect("challenge");
    cases.push(reject_signature(
        "challenge-signature-rejected",
        &first.to_bytes(),
        &ApprovalSignature::Classical(challenge_sig),
        None,
    ));
    let other = SoftwareSigner::from_ed25519_seed([9u8; 32]);
    let wrong = other
        .sign_classical(&approval_payload(&first.to_bytes()))
        .expect("wrong key");
    cases.push(reject_signature(
        "wrong-key",
        &first.to_bytes(),
        &ApprovalSignature::Classical(wrong),
        None,
    ));
    let embedded = embedded_map_payload(&first);
    let embedded_sig = ed.sign_classical(&embedded).expect("embedded");
    cases.push(reject_signature(
        "embedded-map-rejected",
        &first.to_bytes(),
        &ApprovalSignature::Classical(embedded_sig),
        Some(&embedded),
    ));
    let high = high_s(&p_sig);
    cases.push(reject_signature(
        "p256-high-s",
        &oidc.to_bytes(),
        &high,
        None,
    ));
    let p_challenge = p256
        .sign_classical(&crate::challenge::signing_payload(&oidc.to_bytes()))
        .expect("p256 challenge");
    cases.push(reject_signature(
        "p256-challenge-signature",
        &oidc.to_bytes(),
        &ApprovalSignature::Classical(p_challenge),
        None,
    ));
    let other_p = SoftwareSigner::from_p256_seed([9u8; 32]).expect("other p256");
    let wrong_p = other_p
        .sign_classical(&approval_payload(&oidc.to_bytes()))
        .expect("wrong p256");
    cases.push(reject_signature(
        "p256-wrong-key",
        &oidc.to_bytes(),
        &ApprovalSignature::Classical(wrong_p),
        None,
    ));
    let (_other_pk, other_sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&[0x22u8; 32]);
    let wrong_ml = other_sk
        .try_sign_with_seed(&ml_sign_seed, &ml_payload, &[])
        .expect("wrong ml");
    cases.push(reject_signature(
        "ml-dsa-87-wrong-key",
        &ml.to_bytes(),
        &ApprovalSignature::MlDsa87(wrong_ml.to_vec()),
        None,
    ));
    cases.push(reject_signature(
        "p256-der",
        &oidc.to_bytes(),
        &ApprovalSignature::Classical(ClassicalSignature {
            alg: crate::ClassicalAlg::P256,
            bytes: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        }),
        None,
    ));

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"format\": \"identikey-browser-approval-v1\",\n");
    out.push_str("  \"seeds\": {\n");
    out.push_str(&format!("    \"ed25519\": \"{}\",\n", hex(&ed_seed)));
    out.push_str(&format!("    \"p256\": \"{}\",\n", hex(&p_seed)));
    out.push_str(
        "    \"p256_nonce\": \"RFC 6979 via p256::ecdsa::SigningKey::sign. No extra RNG.\",\n",
    );
    out.push_str(&format!("    \"ml_dsa_87\": \"{}\",\n", hex(&ml_seed)));
    out.push_str(&format!(
        "    \"ml_dsa_87_sign\": \"{}\"\n",
        hex(&ml_sign_seed)
    ));
    out.push_str("  },\n");
    out.push_str("  \"cases\": [\n");
    out.push_str(&cases.join(",\n"));
    out.push_str("\n  ]\n}\n");
    out
}

#[cfg(test)]
fn ok_case(name: &str, transcript: &[u8], sig: &ApprovalSignature) -> String {
    format!(
        "    {{\n      \"name\": \"{name}\",\n      \"transcript\": \"{}\",\n      \"payload\": \"{}\",\n      \"sig\": {{\n        \"alg\": \"{}\",\n        \"sig\": \"{}\"\n      }},\n      \"expect\": \"ok\"\n    }}",
        hex(transcript),
        hex(&approval_payload(transcript)),
        sig.alg_tag(),
        hex(sig.bytes())
    )
}

#[cfg(test)]
fn reject_transcript(name: &str, transcript: &[u8]) -> String {
    format!(
        "    {{\n      \"name\": \"{name}\",\n      \"transcript\": \"{}\",\n      \"expect\": \"reject\"\n    }}",
        hex(transcript)
    )
}

#[cfg(test)]
fn reject_signature(
    name: &str,
    transcript: &[u8],
    sig: &ApprovalSignature,
    payload: Option<&[u8]>,
) -> String {
    let payload = match payload {
        Some(p) => format!("      \"payload\": \"{}\",\n", hex(p)),
        None => String::new(),
    };
    format!(
        "    {{\n      \"name\": \"{name}\",\n      \"transcript\": \"{}\",\n{payload}      \"sig\": {{\n        \"alg\": \"{}\",\n        \"sig\": \"{}\"\n      }},\n      \"expect\": \"reject-signature\"\n    }}",
        hex(transcript),
        sig.alg_tag(),
        hex(sig.bytes())
    )
}

#[cfg(test)]
fn item_end(data: &[u8], pos: usize) -> usize {
    let initial = data[pos];
    let major = initial >> 5;
    let info = initial & 0x1f;
    assert!(info < 31, "definite item");
    let width = match info {
        0..=23 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => panic!("arg"),
    };
    let start = pos + 1;
    let end = start + width;
    let arg = if width == 0 {
        u64::from(info)
    } else {
        data[start..end].iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
    };
    let mut next = end;
    match major {
        0 | 1 | 7 => {}
        2 | 3 => next += arg as usize,
        4 => {
            for _ in 0..arg {
                next = item_end(data, next);
            }
        }
        5 => {
            for _ in 0..(arg * 2) {
                next = item_end(data, next);
            }
        }
        6 => next = item_end(data, next),
        _ => panic!("major"),
    }
    next
}

#[cfg(test)]
fn map_pairs(data: &[u8]) -> Vec<(usize, usize)> {
    let n = usize::from(data[0] & 0x1f);
    let mut pos = 1;
    let mut pairs = Vec::with_capacity(n);
    for _ in 0..n {
        let start = pos;
        pos = item_end(data, pos);
        pos = item_end(data, pos);
        pairs.push((start, pos));
    }
    assert_eq!(pos, data.len());
    pairs
}

#[cfg(test)]
fn key_matches(data: &[u8], start: usize, name: &[u8]) -> bool {
    let end = item_end(data, start);
    let key = &data[start..end];
    let len = key.len();
    len == name.len() + 1 && key[0] == 0x60 + name.len() as u8 && &key[1..] == name
}

#[cfg(test)]
fn value_span(data: &[u8], name: &[u8]) -> (usize, usize) {
    for (start, end) in map_pairs(data) {
        if key_matches(data, start, name) {
            return (item_end(data, start), end);
        }
    }
    panic!("missing key {}", String::from_utf8_lossy(name));
}

#[cfg(test)]
fn widen_small_int(data: &[u8], name: &[u8]) -> Vec<u8> {
    let (start, end) = value_span(data, name);
    assert_eq!(end, start + 1);
    assert!(data[start] < 24);
    let mut out = Vec::with_capacity(data.len() + 1);
    out.extend_from_slice(&data[..start]);
    out.push(0x18);
    out.push(data[start]);
    out.extend_from_slice(&data[end..]);
    out
}

#[cfg(test)]
fn swap_first_pairs(data: &[u8]) -> Vec<u8> {
    let pairs = map_pairs(data);
    let (a0, a1) = pairs[0];
    let (b0, b1) = pairs[1];
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[..a0]);
    out.extend_from_slice(&data[b0..b1]);
    out.extend_from_slice(&data[a0..a1]);
    out.extend_from_slice(&data[b1..]);
    out
}

#[cfg(test)]
fn duplicate_key(data: &[u8], name: &[u8]) -> Vec<u8> {
    let pairs = map_pairs(data);
    let (start, end) = pairs
        .into_iter()
        .find(|(start, _)| key_matches(data, *start, name))
        .expect("pair");
    let mut out = Vec::with_capacity(data.len() + (end - start));
    out.extend_from_slice(&data[..end]);
    out.extend_from_slice(&data[start..end]);
    out.extend_from_slice(&data[end..]);
    out[0] += 1;
    out
}

#[cfg(test)]
fn indefinite_map(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 1);
    out.push(0xbf);
    out.extend_from_slice(&data[1..]);
    out.push(0xff);
    out
}

#[cfg(test)]
fn encode_text(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 3);
    if bytes.len() <= 23 {
        out.push(0x60 + bytes.len() as u8);
    } else if bytes.len() < 256 {
        out.push(0x78);
        out.push(bytes.len() as u8);
    } else {
        out.push(0x79);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
fn replace_text(data: &[u8], name: &[u8], text: &str) -> Vec<u8> {
    let (start, end) = value_span(data, name);
    let mut out = Vec::new();
    out.extend_from_slice(&data[..start]);
    out.extend_from_slice(&encode_text(text));
    out.extend_from_slice(&data[end..]);
    out
}

#[cfg(test)]
fn wrap_key_value(data: &[u8]) -> Vec<u8> {
    let (start, end) = value_span(data, b"key");
    let mut out = Vec::new();
    out.extend_from_slice(&data[..start]);
    out.push(0x81);
    out.push(0x81);
    out.extend_from_slice(&data[start..end]);
    out.extend_from_slice(&data[end..]);
    out
}

#[cfg(test)]
fn text_of_total_len(data: &[u8], total: usize) -> Vec<u8> {
    let mut lo = 0usize;
    let mut hi = total;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let got = replace_text(data, b"iss", &"i".repeat(mid));
        if got.len() < total {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let got = replace_text(data, b"iss", &"i".repeat(lo));
    assert_eq!(got.len(), total, "could not hit {total}");
    got
}

#[cfg(test)]
fn map_entry<'a>(m: &'a Map, name: &str) -> &'a CBOR {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
        .expect(name)
}

#[cfg(test)]
fn map_with(canonical: &[u8], edit: impl FnOnce(&mut Map)) -> Vec<u8> {
    let cbor = CBOR::try_from_data(canonical).expect("canonical");
    let mut map = cbor.as_map().expect("map").clone();
    edit(&mut map);
    CBOR::from(map).to_cbor_data()
}

#[cfg(test)]
fn map_without(canonical: &[u8], drop_key: &str) -> Vec<u8> {
    map_with(canonical, |m| {
        let mut next = Map::new();
        for (k, v) in m.iter() {
            if k.as_text() != Some(drop_key) {
                next.insert(k.clone(), v.clone());
            }
        }
        *m = next;
    })
}

#[cfg(test)]
fn key_len_case(canonical: &[u8], alg: &str, key: &[u8]) -> Vec<u8> {
    map_with(canonical, |m| {
        let mut key_map = Map::new();
        key_map.insert("alg", alg);
        key_map.insert("key", CBOR::to_byte_string(key));
        m.insert("key", CBOR::from(key_map));
    })
}

#[cfg(test)]
fn oidc_fields_cbor() -> CBOR {
    let mut map = Map::new();
    map.insert("client_id", "rp.example");
    map.insert("redirect_uri", "https://rp.example/cb");
    map.insert("code_challenge", "chal");
    map.insert("scope", "openid");
    CBOR::from(map)
}

#[cfg(test)]
fn high_s(sig: &ApprovalSignature) -> ApprovalSignature {
    let ApprovalSignature::Classical(classical) = sig else {
        panic!("p256");
    };
    let parsed = p256::ecdsa::Signature::from_slice(&classical.bytes).expect("sig");
    assert!(parsed.normalize_s().is_none(), "RFC 6979 should be low-S");
    use p256::elliptic_curve::ff::PrimeField;
    let mut bytes = parsed.to_bytes();
    let mut repr = p256::FieldBytes::default();
    repr.copy_from_slice(&bytes[32..]);
    let s = p256::Scalar::from_repr(repr).unwrap();
    let neg = -s;
    bytes[32..].copy_from_slice(neg.to_repr().as_slice());
    ApprovalSignature::Classical(ClassicalSignature {
        alg: crate::ClassicalAlg::P256,
        bytes: bytes.to_vec(),
    })
}

#[cfg(test)]
fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
fn rewrite_mode_remote(canonical: &[u8]) -> Vec<u8> {
    let cbor = CBOR::try_from_data(canonical).unwrap();
    let map = cbor.as_map().unwrap();
    let mut out = Map::new();
    for (k, v) in map.iter() {
        if k.as_text() == Some("mode") {
            out.insert("mode", "remote");
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    CBOR::from(out).to_cbor_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::ClassicalAlg;
    use crate::challenge::{signing_payload, Challenge};

    #[test]
    fn ed25519_and_p256_round_trip() {
        let ed = SoftwareSigner::from_ed25519_seed([7u8; 32]);
        let t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        let sig = sign_approval(&ed, &t).unwrap();
        let got = verify_approval(&t.to_bytes(), &sig).unwrap();
        assert_eq!(got, t);
        assert_eq!(sig.alg_tag(), ClassicalAlg::Ed25519.tag());

        let scalar = blake3::derive_key("test p256", b"k");
        let p = SoftwareSigner::from_p256_seed(scalar).unwrap();
        let t = sample_transcript(
            p.classical_public_key(),
            ApprovalUse::OidcAuthorization(OidcFields {
                client_id: "c".into(),
                redirect_uri: "https://r.example/cb".into(),
                code_challenge: "chal".into(),
                scope: "openid".into(),
                nonce: None,
                rp_state: None,
            }),
        );
        let bytes = t.to_bytes();
        let sig = sign_approval(&p, &t).unwrap();
        assert_eq!(verify_approval(&bytes, &sig).unwrap(), t);
    }

    #[test]
    fn remote_mode_and_embedded_map_are_rejected() {
        let ed = SoftwareSigner::from_ed25519_seed([7u8; 32]);
        let t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        let remote = rewrite_mode_remote(&t.to_bytes());
        assert!(ApprovalTranscript::from_bytes(&remote).is_err());
        let embedded = embedded_map_payload(&t);
        assert!(matches!(
            transcript_bytes_from_payload(&embedded),
            Err(AuthError::BrowserApproval("payload-not-bytes"))
        ));
    }

    #[test]
    fn challenge_signature_is_not_an_approval() {
        let ed = SoftwareSigner::from_ed25519_seed([9u8; 32]);
        let t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        let bytes = t.to_bytes();
        let chal = Challenge {
            version: 1,
            audience: "https://auth.identikey.me".into(),
            nonce: bytes.clone(),
            issued_at: t.issued_at,
            expires_at: t.expires_at,
        };
        let sig = ed
            .sign_classical(&signing_payload(&chal.to_bytes()))
            .unwrap();
        assert!(verify_approval(&bytes, &ApprovalSignature::Classical(sig)).is_err());
        let approval = sign_approval(&ed, &t).unwrap();
        let ApprovalSignature::Classical(classical) = &approval else {
            panic!("ed25519");
        };
        assert!(verify_classical(
            t.key.classical().unwrap(),
            &signing_payload(&chal.to_bytes()),
            classical
        )
        .is_err());
        assert_ne!(approval_payload(&bytes), signing_payload(&bytes));
    }

    #[test]
    fn a_different_classical_key_does_not_verify() {
        let ed = SoftwareSigner::from_ed25519_seed([7u8; 32]);
        let other = SoftwareSigner::from_ed25519_seed([8u8; 32]);
        let t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        let foreign = other
            .sign_classical(&approval_payload(&t.to_bytes()))
            .unwrap();
        assert!(verify_approval(&t.to_bytes(), &ApprovalSignature::Classical(foreign)).is_err());
    }

    #[test]
    fn ml_dsa_87_round_trip_and_other_pq_algs_rejected() {
        use fips204::traits::{KeyGen as _, SerDes as _};
        let (pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&[11u8; 32]);
        let pk_bytes = pk.into_bytes();
        let t = sample_approval(
            ApprovalPublicKey::MlDsa87(pk_bytes),
            ApprovalUse::FirstPartySession,
        );
        let sig = sign_approval_ml_dsa87(&sk, &t).unwrap();
        assert_eq!(sig.bytes().len(), ML_DSA_87_SIG);
        assert_eq!(verify_approval(&t.to_bytes(), &sig).unwrap(), t);
        let wrong = ApprovalSignature::Classical(ClassicalSignature {
            alg: ClassicalAlg::Ed25519,
            bytes: vec![0; 64],
        });
        assert!(verify_approval(&t.to_bytes(), &wrong).is_err());

        let cbor = CBOR::try_from_data(&t.to_bytes()).unwrap();
        let map = cbor.as_map().unwrap();
        let mut out = Map::new();
        let mut key = Map::new();
        key.insert("alg", "ml-dsa-65");
        key.insert("key", CBOR::to_byte_string(vec![1u8; 1952]));
        for (k, v) in map.iter() {
            if k.as_text() == Some("key") {
                out.insert("key", CBOR::from(key.clone()));
            } else {
                out.insert(k.clone(), v.clone());
            }
        }
        assert!(ApprovalTranscript::from_bytes(&CBOR::from(out).to_cbor_data()).is_err());
    }

    #[test]
    fn unknown_key_and_long_window_are_rejected() {
        let ed = SoftwareSigner::from_ed25519_seed([7u8; 32]);
        let mut t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        let cbor = CBOR::try_from_data(&t.to_bytes()).unwrap();
        let mut map = cbor.as_map().unwrap().clone();
        map.insert("extra", 1);
        assert!(ApprovalTranscript::from_bytes(&CBOR::from(map).to_cbor_data()).is_err());
        t.expires_at = t.issued_at + 301;
        assert!(ApprovalTranscript::from_bytes(&t.to_bytes()).is_err());
        t.expires_at = t.issued_at + 300;
        let sig = sign_approval(&ed, &t).unwrap();
        assert!(verify_approval(&t.to_bytes(), &sig).is_ok());
    }

    #[test]
    fn nested_arrays_do_not_abort() {
        assert!(ApprovalTranscript::from_bytes(&vec![0x81; 10_000]).is_err());
        assert!(ApprovalTranscript::from_bytes(&vec![0x81; 8_000]).is_err());
    }

    #[test]
    fn sign_refuses_a_transcript_its_decoder_rejects() {
        let ed = SoftwareSigner::from_ed25519_seed([7u8; 32]);
        let mut t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        t.expires_at = t.issued_at + 100_000;
        assert!(sign_approval(&ed, &t).is_err());

        use fips204::traits::{KeyGen as _, SerDes as _};
        let (pk, _) = fips204::ml_dsa_87::KG::keygen_from_seed(&[11u8; 32]);
        let (_, other) = fips204::ml_dsa_87::KG::keygen_from_seed(&[12u8; 32]);
        let t = sample_approval(
            ApprovalPublicKey::MlDsa87(pk.into_bytes()),
            ApprovalUse::FirstPartySession,
        );
        assert!(sign_approval_ml_dsa87(&other, &t).is_err());
    }

    fn vector_path() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/standards/vectors/browser-approval-v1/browser-approval-v1.json")
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn sig_of(v: &serde_json::Value) -> ApprovalSignature {
        let bytes = unhex(v["sig"].as_str().unwrap());
        match v["alg"].as_str().unwrap() {
            "ed25519" => ApprovalSignature::Classical(ClassicalSignature {
                alg: ClassicalAlg::Ed25519,
                bytes,
            }),
            "p256" => ApprovalSignature::Classical(ClassicalSignature {
                alg: ClassicalAlg::P256,
                bytes,
            }),
            "ml-dsa-87" => ApprovalSignature::MlDsa87(bytes),
            other => panic!("alg {other}"),
        }
    }

    #[test]
    fn vectors_on_disk_match_the_generator() {
        let generated = vector_document();
        if std::env::var("IDENTIKEY_REGEN_VECTORS").is_ok() {
            std::fs::write(vector_path(), &generated).expect("write vectors");
        }
        let on_disk = std::fs::read_to_string(vector_path()).expect("committed vector file");
        assert_eq!(
            on_disk, generated,
            "regenerate the committed file from vector_document()"
        );
    }

    #[test]
    fn every_case_on_disk_loads() {
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(vector_path()).unwrap()).unwrap();
        assert_eq!(file["format"], "identikey-browser-approval-v1");
        let cases = file["cases"].as_array().unwrap();
        assert!(cases.len() > 5);
        for case in cases {
            match case["expect"].as_str().unwrap() {
                "ok" => {
                    let transcript = unhex(case["transcript"].as_str().unwrap());
                    let payload = unhex(case["payload"].as_str().unwrap());
                    assert_eq!(approval_payload(&transcript), payload);
                    let got = verify_approval(&transcript, &sig_of(&case["sig"]))
                        .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
                    assert_eq!(got.to_bytes(), transcript);
                    assert_eq!(transcript_bytes_from_payload(&payload).unwrap(), transcript);
                }
                "reject" => {
                    let transcript = unhex(case["transcript"].as_str().unwrap());
                    assert!(
                        ApprovalTranscript::from_bytes(&transcript).is_err(),
                        "{}",
                        case["name"]
                    );
                }
                "reject-payload" => {
                    let payload = unhex(case["payload"].as_str().unwrap());
                    assert!(transcript_bytes_from_payload(&payload).is_err());
                }
                "reject-signature" => {
                    let transcript = unhex(case["transcript"].as_str().unwrap());
                    assert!(
                        verify_approval(&transcript, &sig_of(&case["sig"])).is_err(),
                        "{}",
                        case["name"]
                    );
                    if let Some(payload) = case["payload"].as_str() {
                        let payload = unhex(payload);
                        assert_ne!(approval_payload(&transcript), payload);
                        assert!(transcript_bytes_from_payload(&payload).is_err());
                    }
                }
                other => panic!("expect {other}"),
            }
        }
    }
}
