//! Browser-approval payload (`identikey-browser-approval-v1`).
//!
//! The signed bytes are `dcbor(["identikey-auth/v1", "browser-approval", transcript])`.
//! A Challenge signature is a different second element and does not verify here.

use crate::cbor::{map, Value};
use crate::challenge::CONTEXT;
use crate::error::{AuthError, Result};
use crate::algorithm::PqAlg;
use crate::key::{ClassicalPublicKey, ClassicalSignature, PqPublicKey, PqSignature};
use crate::signer::verify_pq;
use crate::signer::{verify_classical, Signer, SoftwareSigner};

pub const PURPOSE_BROWSER_APPROVAL: &str = "browser-approval";
pub const PURPOSE_FIRST_PARTY: &str = "first-party-session";
pub const PURPOSE_OIDC: &str = "oidc-authorization";
pub const MODE_LOCAL: &str = "local";
/// `exp - iat` is at most this many seconds.
pub const MAX_WINDOW_SECS: u64 = 300;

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

    pub fn to_value(&self) -> Value {
        match self {
            Self::Classical(key) => key.to_value(),
            Self::MlDsa87(key) => map(vec![
                ("alg", Value::Text("ml-dsa-87".into())),
                ("key", Value::Bytes(key.to_vec())),
            ]),
        }
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let alg = v.get("alg")?.as_text()?;
        match alg {
            "ed25519" | "p256" => Ok(Self::Classical(ClassicalPublicKey::from_value(v)?)),
            "ml-dsa-87" => {
                let bytes = v.get("key")?.as_bytes()?;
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
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut entries = vec![
            ("v", Value::Uint(1)),
            ("iss", Value::Text(self.issuer.clone())),
            ("purpose", Value::Text(self.purpose_text().to_string())),
            ("mode", Value::Text(MODE_LOCAL.to_string())),
            ("req", Value::Bytes(self.request_id.to_vec())),
            ("srv", Value::Bytes(self.server_random.to_vec())),
            ("tkt", Value::Bytes(self.ticket_id.to_vec())),
            ("bind", Value::Bytes(self.bind.to_vec())),
            ("iat", Value::Uint(self.issued_at)),
            ("exp", Value::Uint(self.expires_at)),
            ("xid", Value::Bytes(self.xid.to_vec())),
            ("ast", Value::Bytes(self.authority_state.to_vec())),
            ("key", self.key.to_value()),
        ];
        if let ApprovalUse::OidcAuthorization(oidc) = &self.use_for {
            entries.push(("oidc", oidc.to_value()));
        }
        map(entries).to_bytes()
    }

    /// Decode canonical transcript bytes. Unknown keys, a non-local mode,
    /// a window longer than [`MAX_WINDOW_SECS`], and a map that does not
    /// re-encode to the same bytes are rejected.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let v = Value::from_bytes(data)?;
        let parsed = Self::from_value(&v)?;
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

    fn from_value(v: &Value) -> Result<Self> {
        let keys = map_keys(v)?;
        let purpose = v.get("purpose")?.as_text()?;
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
        let version = v.get("v")?.as_uint()?;
        if version != 1 {
            return Err(AuthError::BrowserApproval("version"));
        }
        if v.get("mode")?.as_text()? != MODE_LOCAL {
            return Err(AuthError::BrowserApproval("mode"));
        }
        let issued_at = v.get("iat")?.as_uint()?;
        let expires_at = v.get("exp")?.as_uint()?;
        if expires_at < issued_at || expires_at - issued_at > MAX_WINDOW_SECS {
            return Err(AuthError::BrowserApproval("window"));
        }
        let use_for = match purpose {
            PURPOSE_FIRST_PARTY => ApprovalUse::FirstPartySession,
            PURPOSE_OIDC => ApprovalUse::OidcAuthorization(OidcFields::from_value(v.get("oidc")?)?),
            _ => return Err(AuthError::BrowserApproval("purpose")),
        };
        Ok(Self {
            issuer: v.get("iss")?.as_text()?.to_string(),
            use_for,
            request_id: arr16(v.get("req")?)?,
            server_random: arr32(v.get("srv")?)?,
            ticket_id: arr16(v.get("tkt")?)?,
            bind: arr32(v.get("bind")?)?,
            issued_at,
            expires_at,
            xid: arr32(v.get("xid")?)?,
            authority_state: arr32(v.get("ast")?)?,
            key: ApprovalPublicKey::from_value(v.get("key")?)?,
        })
    }
}

impl OidcFields {
    fn to_value(&self) -> Value {
        let mut entries = vec![
            ("client_id", Value::Text(self.client_id.clone())),
            ("redirect_uri", Value::Text(self.redirect_uri.clone())),
            ("code_challenge", Value::Text(self.code_challenge.clone())),
            ("scope", Value::Text(self.scope.clone())),
        ];
        if let Some(nonce) = &self.nonce {
            entries.push(("nonce", Value::Text(nonce.clone())));
        }
        if let Some(state) = &self.rp_state {
            entries.push(("rp_state", Value::Bytes(state.to_vec())));
        }
        map(entries)
    }

    fn from_value(v: &Value) -> Result<Self> {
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
        let rp_state = match v.get_opt("rp_state")? {
            None => None,
            Some(b) => Some(arr32(b)?),
        };
        let nonce = match v.get_opt("nonce")? {
            None => None,
            Some(t) => Some(t.as_text()?.to_string()),
        };
        Ok(Self {
            client_id: v.get("client_id")?.as_text()?.to_string(),
            redirect_uri: v.get("redirect_uri")?.as_text()?.to_string(),
            code_challenge: v.get("code_challenge")?.as_text()?.to_string(),
            scope: v.get("scope")?.as_text()?.to_string(),
            nonce,
            rp_state,
        })
    }
}

/// `dcbor([CONTEXT, "browser-approval", bstr(transcript bytes)])`.
pub fn approval_payload(transcript_bytes: &[u8]) -> Vec<u8> {
    Value::Array(vec![
        Value::Text(CONTEXT.to_string()),
        Value::Text(PURPOSE_BROWSER_APPROVAL.to_string()),
        Value::Bytes(transcript_bytes.to_vec()),
    ])
    .to_bytes()
}

/// Return the transcript byte string inside a payload. The third element
/// must be a byte string. A transcript map in that position is rejected.
pub fn transcript_bytes_from_payload(payload: &[u8]) -> Result<Vec<u8>> {
    let v = Value::from_bytes(payload)?;
    let Value::Array(items) = v else {
        return Err(AuthError::BrowserApproval("payload"));
    };
    if items.len() != 3 {
        return Err(AuthError::BrowserApproval("payload"));
    }
    if items[0].as_text()? != CONTEXT || items[1].as_text()? != PURPOSE_BROWSER_APPROVAL {
        return Err(AuthError::BrowserApproval("payload"));
    }
    match &items[2] {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AuthError::BrowserApproval("payload-not-bytes")),
    }
}

/// Sign `transcript` with the operational classical key. The transcript's
/// `key` must already be that operational public key.
pub fn sign_approval(
    signer: &SoftwareSigner,
    transcript: &ApprovalTranscript,
) -> Result<ApprovalSignature> {
    let ApprovalPublicKey::Classical(key) = &transcript.key else {
        return Err(AuthError::BrowserApproval("key"));
    };
    if key != &signer.classical_public_key() {
        return Err(AuthError::BrowserApproval("key"));
    }
    let payload = approval_payload(&transcript.to_bytes());
    Ok(ApprovalSignature::Classical(signer.sign_classical(&payload)?))
}

/// Sign with an ML-DSA-87 operational key. The signature is FIPS 204 pure
/// ML-DSA over the payload, context empty, the same construction native
/// identity and recrypt use for this parameter set. There is no second
/// signature. The transcript key must be this public key.
pub fn sign_approval_ml_dsa87(
    secret: &fips204::ml_dsa_87::PrivateKey,
    transcript: &ApprovalTranscript,
) -> Result<ApprovalSignature> {
    let ApprovalPublicKey::MlDsa87(_) = &transcript.key else {
        return Err(AuthError::BrowserApproval("key"));
    };
    use fips204::traits::Signer as _;
    let payload = approval_payload(&transcript.to_bytes());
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

fn map_keys(v: &Value) -> Result<Vec<String>> {
    match v {
        Value::Map(entries) => Ok(entries.iter().map(|(k, _)| k.clone()).collect()),
        _ => Err(AuthError::Cbor("expected map".into())),
    }
}

fn exact_keys(got: &[String], expect_sorted: &[&str]) -> Result<()> {
    let mut got_sorted: Vec<&str> = got.iter().map(|s| s.as_str()).collect();
    got_sorted.sort_unstable();
    if got_sorted.as_slice() != expect_sorted {
        return Err(AuthError::BrowserApproval("unknown-key"));
    }
    Ok(())
}

fn arr16(v: &Value) -> Result<[u8; 16]> {
    let b = v.as_bytes()?;
    b.try_into()
        .map_err(|_| AuthError::BrowserApproval("length"))
}

fn arr32(v: &Value) -> Result<[u8; 32]> {
    let b = v.as_bytes()?;
    b.try_into()
        .map_err(|_| AuthError::BrowserApproval("length"))
}

/// A payload whose third element is the transcript map, not its bytes.
pub fn embedded_map_payload(transcript: &ApprovalTranscript) -> Vec<u8> {
    let raw = transcript.to_bytes();
    let map_value = Value::from_bytes(&raw).expect("transcript encodes");
    Value::Array(vec![
        Value::Text(CONTEXT.to_string()),
        Value::Text(PURPOSE_BROWSER_APPROVAL.to_string()),
        map_value,
    ])
    .to_bytes()
}

fn sample_transcript(key: ClassicalPublicKey, use_for: ApprovalUse) -> ApprovalTranscript {
    sample_approval(ApprovalPublicKey::Classical(key), use_for)
}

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

/// The committed vector document. Fixed seeds, no clock and no OS RNG.
pub fn vector_document() -> String {
    let ed_seed = blake3::derive_key("identikey-browser-approval-v1 ed25519", b"vector");
    let p_seed = blake3::derive_key("identikey-browser-approval-v1 p256", b"vector");
    let ed = SoftwareSigner::from_ed25519_seed(ed_seed);
    let p256 = SoftwareSigner::from_p256_seed(p_seed).expect("vector p256 scalar");
    let first = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
    let oidc = sample_transcript(
        p256.classical_public_key(),
        ApprovalUse::OidcAuthorization(OidcFields {
            client_id: "rp.example".into(),
            redirect_uri: "https://rp.example/cb".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            scope: "openid".into(),
            nonce: Some("n-1".into()),
            rp_state: Some([0x33; 32]),
        }),
    );
    let ed_sig = sign_approval(&ed, &first).expect("ed25519");
    let mut rng = VectorRng {
        seed: blake3::derive_key("identikey-browser-approval-v1 p256-nonce", b"vector"),
        n: 0,
    };
    let p_sig = p256
        .sign_classical_with_rng(&approval_payload(&oidc.to_bytes()), &mut rng)
        .expect("p256");
    let remote = rewrite_mode_remote(&first.to_bytes());
    let embedded = embedded_map_payload(&first);
    let challenge_sig = ed
        .sign_classical(&crate::challenge::signing_payload(&first.to_bytes()))
        .expect("challenge");
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"format\": \"identikey-browser-approval-v1\",\n");
    out.push_str("  \"seeds\": {\n");
    out.push_str(&format!("    \"ed25519\": \"{}\",\n", hex(&ed_seed)));
    out.push_str(&format!("    \"p256\": \"{}\",\n", hex(&p_seed)));
    out.push_str("    \"p256_nonce\": \"BLAKE3 derive_key label 'identikey-browser-approval-v1 p256-nonce', context 'vector', then a counter. Not RFC 6979.\"\n");
    out.push_str("  },\n");
    out.push_str("  \"cases\": [\n");
    push_ok(&mut out, "first-party-ed25519", &first.to_bytes(), &ed_sig);
    out.push_str(",\n");
    push_ok(
        &mut out,
        "oidc-p256",
        &oidc.to_bytes(),
        &ApprovalSignature::Classical(p_sig),
    );
    out.push_str(",\n");
    out.push_str("    {\n");
    out.push_str("      \"name\": \"mode-remote-rejected\",\n");
    out.push_str(&format!("      \"transcript\": \"{}\",\n", hex(&remote)));
    out.push_str("      \"expect\": \"reject\"\n");
    out.push_str("    },\n");
    out.push_str("    {\n");
    out.push_str("      \"name\": \"embedded-map-rejected\",\n");
    out.push_str(&format!("      \"payload\": \"{}\",\n", hex(&embedded)));
    out.push_str("      \"expect\": \"reject-payload\"\n");
    out.push_str("    },\n");
    out.push_str("    {\n");
    out.push_str("      \"name\": \"challenge-signature-rejected\",\n");
    out.push_str(&format!(
        "      \"transcript\": \"{}\",\n",
        hex(&first.to_bytes())
    ));
    out.push_str("      \"sig\": {\n");
    out.push_str(&format!(
        "        \"alg\": \"{}\",\n",
        challenge_sig.alg.tag()
    ));
    out.push_str(&format!(
        "        \"sig\": \"{}\"\n",
        hex(&challenge_sig.bytes)
    ));
    out.push_str("      },\n");
    out.push_str("      \"expect\": \"reject-signature\"\n");
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn push_ok(out: &mut String, name: &str, transcript: &[u8], sig: &ApprovalSignature) {
    out.push_str("    {\n");
    out.push_str(&format!("      \"name\": \"{name}\",\n"));
    out.push_str(&format!("      \"transcript\": \"{}\",\n", hex(transcript)));
    out.push_str(&format!(
        "      \"payload\": \"{}\",\n",
        hex(&approval_payload(transcript))
    ));
    out.push_str("      \"sig\": {\n");
    out.push_str(&format!("        \"alg\": \"{}\",\n", sig.alg_tag()));
    out.push_str(&format!("        \"sig\": \"{}\"\n", hex(sig.bytes())));
    out.push_str("      },\n");
    out.push_str("      \"expect\": \"ok\"\n");
    out.push_str("    }");
}

struct VectorRng {
    seed: [u8; 32],
    n: u64,
}

impl rand_core::RngCore for VectorRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut off = 0;
        while off < dest.len() {
            let block = blake3::keyed_hash(&self.seed, &self.n.to_le_bytes());
            self.n = self.n.wrapping_add(1);
            let take = (dest.len() - off).min(32);
            dest[off..off + take].copy_from_slice(&block.as_bytes()[..take]);
            off += take;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for VectorRng {}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn rewrite_mode_remote(canonical: &[u8]) -> Vec<u8> {
    let Value::Map(mut entries) = Value::from_bytes(canonical).unwrap() else {
        panic!("map");
    };
    for (k, v) in &mut entries {
        if k == "mode" {
            *v = Value::Text("remote".into());
        }
    }
    Value::Map(entries).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::ClassicalAlg;
    use crate::challenge::{signing_payload, Challenge};

    struct FixedRng(pub [u8; 32]);
    impl rand_core::RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            u32::from_le_bytes(self.0[..4].try_into().unwrap())
        }
        fn next_u64(&mut self) -> u64 {
            u64::from_le_bytes(self.0[..8].try_into().unwrap())
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0[i % 32];
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for FixedRng {}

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
        let mut rng = FixedRng([3u8; 32]);
        let sig = p
            .sign_classical_with_rng(&approval_payload(&bytes), &mut rng)
            .unwrap();
        assert_eq!(
            verify_approval(&bytes, &ApprovalSignature::Classical(sig)).unwrap(),
            t
        );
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
        assert!(
            verify_classical(
                t.key.classical().unwrap(),
                &signing_payload(&chal.to_bytes()),
                classical
            )
            .is_err()
        );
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

        let mut bytes = t.to_bytes();
        let Value::Map(mut entries) = Value::from_bytes(&bytes).unwrap() else {
            panic!("map");
        };
        for (k, v) in &mut entries {
            if k == "key" {
                *v = map(vec![
                    ("alg", Value::Text("ml-dsa-65".into())),
                    ("key", Value::Bytes(vec![1; 1952])),
                ]);
            }
        }
        bytes = Value::Map(entries).to_bytes();
        assert!(ApprovalTranscript::from_bytes(&bytes).is_err());
    }

    #[test]
    fn unknown_key_and_long_window_are_rejected() {
        let ed = SoftwareSigner::from_ed25519_seed([7u8; 32]);
        let mut t = sample_transcript(ed.classical_public_key(), ApprovalUse::FirstPartySession);
        let mut bytes = t.to_bytes();
        let Value::Map(mut entries) = Value::from_bytes(&bytes).unwrap() else {
            panic!("map");
        };
        entries.push(("extra".into(), Value::Uint(1)));
        assert!(ApprovalTranscript::from_bytes(&Value::Map(entries).to_bytes()).is_err());
        t.expires_at = t.issued_at + 301;
        bytes = t.to_bytes();
        assert!(ApprovalTranscript::from_bytes(&bytes).is_err());
    }
}
