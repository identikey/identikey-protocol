//! IKEYW v3 key slots. The envelope plaintext is unchanged. The shell
//! encrypts it under a random wallet key, and each slot wraps that key.

use anyhow::anyhow;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use identikey_auth::{AuthError, HardwareSecret, P256Point};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{SecretKey, ecdh::diffie_hellman};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::envelope::{self, WalletIdentity};
use crate::format::{self, WalletData, WalletParams, derive_key};

const VERSION: u8 = 3;
const PASSWORD: u8 = 0x01;
const DEVICE: u8 = 0x02;
const KIND_ECDH: u8 = 0x01;
const HKDF_SALT: &[u8] = b"IKEYW-v3-slot";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotKind {
    Password,
    Device,
    Unknown(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotInfo {
    pub kind: SlotKind,
    pub hardware: bool,
    pub user_presence: bool,
    pub on_this_device: Option<bool>,
}

#[derive(Debug)]
pub enum WalletError {
    HardwareRequired,
    WrongDevice,
    Hardware(AuthError),
    WrongPassword,
    Corrupt(&'static str),
    UnsupportedVersion(u8),
    V1,
    Io(std::io::Error),
    EmptyPassword,
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HardwareRequired => write!(f, "this wallet needs the device hardware secret"),
            Self::WrongDevice => write!(f, "no device slot matches this hardware key"),
            Self::Hardware(e) => write!(f, "hardware secret: {e}"),
            Self::WrongPassword => write!(f, "wrong password"),
            Self::Corrupt(m) => write!(f, "corrupt wallet: {m}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported wallet version: {v}"),
            Self::V1 => write!(f, "wallet format v1 is rejected"),
            Self::Io(e) => write!(f, "{e}"),
            Self::EmptyPassword => write!(f, "backup password is empty"),
        }
    }
}

pub struct Opened<I: WalletIdentity> {
    pub data: WalletData<I>,
    pub wallet_key: [u8; 32],
    pub header: Vec<u8>,
    pub slots: Vec<SlotInfo>,
}

pub fn create_bound<I: WalletIdentity>(
    data: &WalletData<I>,
    password: &str,
    hardware: &dyn HardwareSecret,
    params: &WalletParams,
) -> Result<(Vec<u8>, [u8; 32], Vec<u8>, Vec<SlotInfo>), WalletError> {
    let mut salt = [0u8; 32];
    let mut wrap_nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut wrap_nonce);
    let ephemeral = SecretKey::random(&mut rand::rngs::OsRng);
    let peer = P256Point::from_compressed(
        ephemeral.public_key().to_encoded_point(true).as_bytes(),
    )
    .map_err(WalletError::Hardware)?;
    let hw = hardware.public_key();
    let z_sw = diffie_hellman(
        ephemeral.to_nonzero_scalar(),
        hw.public_key().as_affine(),
    );
    let secret_sw = sha256(z_sw.raw_secret_bytes());
    let secret_hw = hardware.agree(&peer).map_err(WalletError::Hardware)?;
    if !ct_eq(secret_sw.as_slice(), secret_hw.as_slice()) {
        return Err(WalletError::Hardware(AuthError::Backend(
            "hardware agreement did not match".into(),
        )));
    }
    let mut wallet_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut wallet_key);
    let slot = device_slot(password, &salt, &hw, &peer, hardware, &wrap_nonce, &wallet_key, &secret_hw)?;
    let mut header = vec![0u8; 7];
    header[0..5].copy_from_slice(format::MAGIC);
    header[5] = VERSION;
    header[6] = 1;
    header.extend_from_slice(&slot);
    let file = seal_body(data, &wallet_key, &header, params)?;
    let info = vec![slot_info_device(hardware, Some(true))];
    Ok((file, wallet_key, header, info))
}

pub fn export_backup<I: WalletIdentity>(
    data: &WalletData<I>,
    backup_password: &str,
    params: &WalletParams,
) -> Result<Vec<u8>, WalletError> {
    if backup_password.is_empty() {
        return Err(WalletError::EmptyPassword);
    }
    let mut salt = [0u8; 32];
    let mut wrap_nonce = [0u8; 24];
    let mut wallet_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut wrap_nonce);
    rand::thread_rng().fill_bytes(&mut wallet_key);
    let pw = derive_key(backup_password, &salt).map_err(|_| WalletError::Corrupt("argon2"))?;
    let slot = password_slot(&salt, &wrap_nonce, &pw, &wallet_key)?;
    let mut header = vec![0u8; 7];
    header[0..5].copy_from_slice(format::MAGIC);
    header[5] = VERSION;
    header[6] = 1;
    header.extend_from_slice(&slot);
    seal_body(data, &wallet_key, &header, params)
}

pub fn open_password<I: WalletIdentity>(
    bytes: &[u8],
    password: &str,
    params: &WalletParams,
) -> Result<Opened<I>, WalletError> {
    open_inner(bytes, password, None, params)
}

pub fn open_bound<I: WalletIdentity>(
    bytes: &[u8],
    password: &str,
    hardware: Option<&dyn HardwareSecret>,
    params: &WalletParams,
) -> Result<Opened<I>, WalletError> {
    open_inner(bytes, password, hardware, params)
}

pub fn reseal<I: WalletIdentity>(
    data: &WalletData<I>,
    wallet_key: &[u8; 32],
    header: &[u8],
    params: &WalletParams,
) -> Result<Vec<u8>, WalletError> {
    seal_body(data, wallet_key, header, params)
}

fn open_inner<I: WalletIdentity>(
    bytes: &[u8],
    password: &str,
    hardware: Option<&dyn HardwareSecret>,
    params: &WalletParams,
) -> Result<Opened<I>, WalletError> {
    if bytes.len() < 7 || &bytes[0..5] != format::MAGIC {
        return Err(WalletError::Corrupt("magic"));
    }
    match bytes[5] {
        1 => return Err(WalletError::V1),
        2 => {
            let data = format::open_with_password(bytes, password, params)
                .map_err(|_| WalletError::WrongPassword)?;
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&bytes[6..38]);
            let key = derive_key(password, &salt).map_err(|_| WalletError::WrongPassword)?;
            return Ok(Opened {
                data,
                wallet_key: key,
                header: Vec::new(),
                slots: vec![SlotInfo {
                    kind: SlotKind::Password,
                    hardware: false,
                    user_presence: false,
                    on_this_device: None,
                }],
            });
        }
        VERSION => {}
        other => return Err(WalletError::UnsupportedVersion(other)),
    }
    let (header, parsed) = parse_slots(bytes)?;
    let mut infos = Vec::new();
    let mut opened: Option<[u8; 32]> = None;
    let mut tried = false;
    for slot in &parsed {
        match &slot.kind {
            ParsedKind::Password { salt, wrap_nonce, wrapped, header_bytes } => {
                tried = true;
                let pw = derive_key(password, salt).map_err(|_| WalletError::Corrupt("argon2"))?;
                if let Some(key) = unwrap_slot(&pw, wrap_nonce, wrapped, header_bytes) {
                    opened = Some(key);
                    break;
                }
            }
            ParsedKind::Skip { .. } => {}
            ParsedKind::Device { .. } => {}
        }
    }
    if opened.is_none() {
        if let Some(hw) = hardware {
            for slot in &parsed {
                if let ParsedKind::Device {
                    hw_key,
                    peer,
                    salt,
                    wrap_nonce,
                    wrapped,
                    header_bytes,
                    ..
                } = &slot.kind
                {
                    if hw_key != &hw.public_key() {
                        continue;
                    }
                    tried = true;
                    let secret = hw.agree(peer).map_err(WalletError::Hardware)?;
                    let pw = derive_key(password, salt).map_err(|_| WalletError::Corrupt("argon2"))?;
                    let mut ikm = [0u8; 64];
                    ikm[..32].copy_from_slice(&pw);
                    ikm[32..].copy_from_slice(secret.as_slice());
                    let slot_key = hkdf(&ikm, header_bytes);
                    if let Some(key) = unwrap_slot(&slot_key, wrap_nonce, wrapped, header_bytes) {
                        opened = Some(key);
                        break;
                    }
                }
            }
            if opened.is_none() && !parsed.iter().any(|s| matches!(&s.kind, ParsedKind::Device { hw_key, .. } if *hw_key == hw.public_key()))
                && !parsed.iter().any(|s| matches!(s.kind, ParsedKind::Password { .. }))
            {
                return Err(WalletError::WrongDevice);
            }
        } else if parsed.iter().any(|s| matches!(s.kind, ParsedKind::Device { .. }))
            && !parsed.iter().any(|s| matches!(s.kind, ParsedKind::Password { .. }))
        {
            return Err(WalletError::HardwareRequired);
        }
    }
    let Some(wallet_key) = opened else {
        return Err(if tried {
            WalletError::WrongPassword
        } else {
            WalletError::Corrupt("no slot")
        });
    };
    for slot in &parsed {
        infos.push(match &slot.kind {
            ParsedKind::Password { .. } => SlotInfo {
                kind: SlotKind::Password,
                hardware: false,
                user_presence: false,
                on_this_device: None,
            },
            ParsedKind::Device { flags, hw_key, .. } => SlotInfo {
                kind: SlotKind::Device,
                hardware: flags & 0b10 != 0,
                user_presence: flags & 0b01 != 0,
                on_this_device: hardware.map(|hw| hw.public_key() == *hw_key),
            },
            ParsedKind::Skip { slot_type } => SlotInfo {
                kind: SlotKind::Unknown(*slot_type),
                hardware: false,
                user_presence: false,
                on_this_device: None,
            },
        });
    }
    let body = decrypt_body(&bytes[header.len()..], &wallet_key, &header)?;
    let data = envelope::from_envelope(&body, params).map_err(|_| WalletError::Corrupt("envelope"))?;
    Ok(Opened {
        data,
        wallet_key,
        header,
        slots: infos,
    })
}

enum ParsedKind {
    Password {
        salt: [u8; 32],
        wrap_nonce: [u8; 24],
        wrapped: Vec<u8>,
        header_bytes: Vec<u8>,
    },
    Device {
        flags: u8,
        hw_key: P256Point,
        peer: P256Point,
        salt: [u8; 32],
        wrap_nonce: [u8; 24],
        wrapped: Vec<u8>,
        header_bytes: Vec<u8>,
    },
    Skip { slot_type: u8 },
}

struct ParsedSlot {
    kind: ParsedKind,
}

fn parse_slots(bytes: &[u8]) -> Result<(Vec<u8>, Vec<ParsedSlot>), WalletError> {
    let n = bytes[6] as usize;
    if n == 0 || n > 8 {
        return Err(WalletError::Corrupt("slot_count"));
    }
    let mut off = 7;
    let mut slots = Vec::new();
    for _ in 0..n {
        if off + 3 > bytes.len() {
            return Err(WalletError::Corrupt("slot header"));
        }
        let slot_type = bytes[off];
        let body_len = u16::from_be_bytes([bytes[off + 1], bytes[off + 2]]) as usize;
        let slot_end = off + 3 + body_len;
        if slot_end > bytes.len() {
            return Err(WalletError::Corrupt("body_len"));
        }
        let raw = &bytes[off..slot_end];
        let kind = match slot_type {
            PASSWORD if body_len == 104 => {
                let mut salt = [0u8; 32];
                let mut wrap_nonce = [0u8; 24];
                salt.copy_from_slice(&raw[3..35]);
                wrap_nonce.copy_from_slice(&raw[35..59]);
                ParsedKind::Password {
                    salt,
                    wrap_nonce,
                    wrapped: raw[59..].to_vec(),
                    header_bytes: raw[..35].to_vec(),
                }
            }
            DEVICE => {
                if raw.len() < 5 {
                    return Err(WalletError::Corrupt("device slot"));
                }
                let hw_kind = raw[3];
                let flags = raw[4];
                if flags & !0b11 != 0 {
                    return Err(WalletError::Corrupt("flags"));
                }
                if hw_kind != KIND_ECDH {
                    ParsedKind::Skip { slot_type }
                } else if body_len != 172 {
                    return Err(WalletError::Corrupt("device body_len"));
                } else {
                    let mut salt = [0u8; 32];
                    let mut wrap_nonce = [0u8; 24];
                    salt.copy_from_slice(&raw[5..37]);
                    let hw_key = P256Point::from_compressed(&raw[37..70])
                        .map_err(|_| WalletError::Corrupt("hw_key"))?;
                    let peer = P256Point::from_compressed(&raw[70..103])
                        .map_err(|_| WalletError::Corrupt("peer"))?;
                    wrap_nonce.copy_from_slice(&raw[103..127]);
                    ParsedKind::Device {
                        flags,
                        hw_key,
                        peer,
                        salt,
                        wrap_nonce,
                        wrapped: raw[127..].to_vec(),
                        header_bytes: raw[..103].to_vec(),
                    }
                }
            }
            _ => ParsedKind::Skip { slot_type },
        };
        slots.push(ParsedSlot { kind });
        off = slot_end;
    }
    Ok((bytes[..off].to_vec(), slots))
}

fn device_slot(
    password: &str,
    salt: &[u8; 32],
    hw: &P256Point,
    peer: &P256Point,
    hardware: &dyn HardwareSecret,
    wrap_nonce: &[u8; 24],
    wallet_key: &[u8; 32],
    secret: &[u8; 32],
) -> Result<Vec<u8>, WalletError> {
    let mut slot = Vec::with_capacity(175);
    slot.push(DEVICE);
    slot.extend_from_slice(&172u16.to_be_bytes());
    slot.push(KIND_ECDH);
    let mut flags = 0u8;
    if hardware.user_presence() {
        flags |= 0b01;
    }
    if hardware.is_hardware() {
        flags |= 0b10;
    }
    slot.push(flags);
    slot.extend_from_slice(salt);
    slot.extend_from_slice(hw.as_bytes());
    slot.extend_from_slice(peer.as_bytes());
    let header = slot.clone();
    let pw = derive_key(password, salt).map_err(|_| WalletError::Corrupt("argon2"))?;
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(&pw);
    ikm[32..].copy_from_slice(secret);
    let slot_key = hkdf(&ikm, &header);
    let wrapped = aead(&slot_key, wrap_nonce, wallet_key, &header)?;
    slot.extend_from_slice(wrap_nonce);
    slot.extend_from_slice(&wrapped);
    Ok(slot)
}

fn password_slot(
    salt: &[u8; 32],
    wrap_nonce: &[u8; 24],
    pw_key: &[u8; 32],
    wallet_key: &[u8; 32],
) -> Result<Vec<u8>, WalletError> {
    let mut slot = Vec::with_capacity(107);
    slot.push(PASSWORD);
    slot.extend_from_slice(&104u16.to_be_bytes());
    slot.extend_from_slice(salt);
    let header = slot.clone();
    let wrapped = aead(pw_key, wrap_nonce, wallet_key, &header)?;
    slot.extend_from_slice(wrap_nonce);
    slot.extend_from_slice(&wrapped);
    Ok(slot)
}

fn seal_body<I: WalletIdentity>(
    data: &WalletData<I>,
    wallet_key: &[u8; 32],
    header: &[u8],
    params: &WalletParams,
) -> Result<Vec<u8>, WalletError> {
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce);
    let plain = envelope::to_envelope(data, params).map_err(|_| WalletError::Corrupt("envelope"))?;
    let cipher = aead(wallet_key, &nonce, &plain, header)?;
    let mut out = header.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&cipher);
    Ok(out)
}

fn decrypt_body(rest: &[u8], key: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    if rest.len() < 24 + 16 {
        return Err(WalletError::Corrupt("body"));
    }
    let nonce: [u8; 24] = rest[..24].try_into().unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| WalletError::Corrupt("key"))?;
    let plain = cipher
        .decrypt(
            &nonce.into(),
            Payload { msg: &rest[24..], aad },
        )
        .map_err(|_| WalletError::Corrupt("body"))?;
    Ok(Zeroizing::new(plain))
}

fn unwrap_slot(key: &[u8; 32], nonce: &[u8; 24], wrapped: &[u8], aad: &[u8]) -> Option<[u8; 32]> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).ok()?;
    let plain = cipher
        .decrypt(&(*nonce).into(), Payload { msg: wrapped, aad })
        .ok()?;
    if plain.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&plain);
    Some(key)
}

fn aead(key: &[u8; 32], nonce: &[u8; 24], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>, WalletError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| WalletError::Corrupt("key"))?;
    cipher
        .encrypt(&(*nonce).into(), Payload { msg, aad })
        .map_err(|_| WalletError::Corrupt("aead"))
}

fn hkdf(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32-byte okm");
    out
}

fn sha256(bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Zeroizing::new(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

fn slot_info_device(hardware: &dyn HardwareSecret, on_this: Option<bool>) -> SlotInfo {
    SlotInfo {
        kind: SlotKind::Device,
        hardware: hardware.is_hardware(),
        user_presence: hardware.user_presence(),
        on_this_device: on_this,
    }
}

pub fn version_of(bytes: &[u8]) -> Option<u8> {
    if bytes.len() >= 6 && &bytes[0..5] == format::MAGIC {
        Some(bytes[5])
    } else {
        None
    }
}

impl std::error::Error for WalletError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::basic::tests::test_identity;
    use crate::{BasicIdentity, Wallet};
    use identikey_auth::{HardwareSecret, SoftwareSecret};

    struct Liar {
        inner: SoftwareSecret,
    }

    impl HardwareSecret for Liar {
        fn public_key(&self) -> P256Point {
            self.inner.public_key()
        }
        fn agree(&self, _: &P256Point) -> identikey_auth::Result<Zeroizing<[u8; 32]>> {
            Ok(Zeroizing::new([9u8; 32]))
        }
        fn is_hardware(&self) -> bool {
            false
        }
        fn user_presence(&self) -> bool {
            false
        }
    }

    fn data() -> WalletData<BasicIdentity> {
        let mut data = WalletData::new();
        data.identities.insert("alice".into(), test_identity(1));
        data
    }

    #[test]
    fn device_slot_round_trip_and_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.ikeyw");
        let hw = SoftwareSecret::generate();
        let wallet = Wallet::create_bound(&path, data(), "unlock-pass", &hw).unwrap();
        assert!(matches!(wallet.slots()[0].kind, SlotKind::Device));
        assert_eq!(wallet.slots()[0].on_this_device, Some(true));
        let opened = Wallet::<BasicIdentity>::open_bound(&path, "unlock-pass", Some(&hw)).unwrap();
        assert!(opened.data.identities.contains_key("alice"));
        opened.persist().unwrap();
        let again = Wallet::<BasicIdentity>::open_bound(&path, "unlock-pass", Some(&hw)).unwrap();
        assert!(again.data.identities.contains_key("alice"));
        let backup = dir.path().join("backup.ikeyw");
        opened.export_backup(&backup, "a-much-longer-backup-passphrase").unwrap();
        let from_backup = Wallet::<BasicIdentity>::open(&backup, "a-much-longer-backup-passphrase").unwrap();
        assert!(from_backup.data.identities.contains_key("alice"));
        assert!(Wallet::<BasicIdentity>::open(&path, "unlock-pass").is_err());
    }

    #[test]
    fn mismatched_secret_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.ikeyw");
        let hw = SoftwareSecret::generate();
        let liar = Liar { inner: hw };
        let err = Wallet::<BasicIdentity>::create_bound(&path, data(), "unlock-pass", &liar);
        assert!(err.is_err());
        assert!(!path.exists());
    }

    #[test]
    fn wrong_device_does_not_need_a_second_argon_success() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.ikeyw");
        let hw = SoftwareSecret::generate();
        Wallet::<BasicIdentity>::create_bound(&path, data(), "unlock-pass", &hw).unwrap();
        let other = SoftwareSecret::generate();
        let err = match Wallet::<BasicIdentity>::open_bound(&path, "unlock-pass", Some(&other)) {
            Err(e) => e,
            Ok(_) => panic!("wrong device opened the file"),
        };
        assert!(matches!(err, WalletError::WrongDevice));
    }
}

#[allow(dead_code)]
fn _anyhow_bridge(e: WalletError) -> anyhow::Error {
    anyhow!(e.to_string())
}
