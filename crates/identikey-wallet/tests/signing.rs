//! Signer references: explicit source, no fallback, protected key files.
//! Every wallet and key here is disposable. No test touches a keychain.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Once;

use identikey_auth::{Signer as _, SoftwareSigner, verify_classical};
use identikey_wallet::signing::{Reference, load_seed_file, resolve, write_seed_file};
use identikey_wallet::{BasicIdentity, Wallet, WalletData};
use tempfile::TempDir;

const PASSWORD: &str = "disposable";
const SEED: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [8; 32];

fn env() {
    static ONCE: Once = Once::new();
    // SAFETY: set once, before any test in this process reads them.
    ONCE.call_once(|| unsafe {
        std::env::set_var("IDENTIKEY_NO_KEYCHAIN", "1");
        std::env::set_var("IDENTIKEY_WALLET_PASSWORD", PASSWORD);
        std::env::set_var("IDENTIKEY_WALLET", "/nonexistent/wallet.ikeyw");
        std::env::remove_var("IDENTIKEY_WALLET_KEY");
    });
}

/// Seed files need a directory with mode 0700.
fn private_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn public(seed: [u8; 32]) -> Vec<u8> {
    SoftwareSigner::from_ed25519_seed(seed)
        .classical_public_key()
        .bytes
}

/// `ci` holds SEED. `active` is the active identity and holds OTHER.
fn wallet(dir: &TempDir) -> std::path::PathBuf {
    env();
    let mut data = WalletData::new();
    for (name, seed) in [("ci", SEED), ("active", OTHER)] {
        data.identities.insert(
            name.into(),
            BasicIdentity::new(1, public(seed), seed.to_vec()),
        );
    }
    let mut broken = BasicIdentity::new(1, public(OTHER), SEED.to_vec());
    data.identities.insert("mismatch".into(), broken.clone());
    broken.ed25519.secret.truncate(31);
    data.identities.insert("short".into(), broken);
    data.active_identity = Some("active".into());
    let path = dir.path().join("wallet.ikeyw");
    Wallet::create(&path, data, PASSWORD).unwrap();
    path
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn refusal(reference: &str, wallet: Option<&Path>) -> String {
    match resolve(reference, wallet, true) {
        Ok(_) => panic!("{reference} resolved"),
        Err(error) => format!("{error:#}"),
    }
}

fn file_refusal(path: &Path) -> String {
    refusal(&format!("file:{}", path.display()), None)
}

#[test]
fn wallet_and_file_give_the_same_signature() {
    let dir = private_dir();
    let wallet = wallet(&dir);
    let key = dir.path().join("ci.key");
    write_seed_file(&key, &SEED).unwrap();
    let file = format!("file:{}", key.display());

    let expected = SoftwareSigner::from_ed25519_seed(SEED)
        .sign_classical(b"payload")
        .unwrap();
    for reference in ["ci", "wallet:ci", file.as_str()] {
        let signer = resolve(reference, Some(&wallet), true).unwrap();
        let signature = signer.sign_classical(b"payload").unwrap();
        assert_eq!(signature.bytes, expected.bytes, "{reference}");
        verify_classical(&signer.classical_public_key(), b"payload", &signature).unwrap();
    }
}

#[test]
fn a_missing_identity_or_wallet_never_falls_back() {
    let dir = private_dir();
    let wallet = wallet(&dir);
    assert!(refusal("missing", Some(&wallet)).contains("not found"));
    assert!(refusal("", Some(&wallet)).contains("reference"));
    assert!(refusal("wallet:", Some(&wallet)).contains("reference"));
    assert!(refusal("file:", Some(&wallet)).contains("path"));

    // A file on disk with the identity's name is not a second source.
    let key = dir.path().join("bare.key");
    write_seed_file(&key, &SEED).unwrap();
    assert!(refusal(key.to_str().unwrap(), Some(&wallet)).contains("not found"));

    // No path given: IDENTIKEY_WALLET applies, not the platform default.
    assert!(refusal("ci", None).contains("/nonexistent/wallet.ikeyw"));
    let absent = dir.path().join("absent.ikeyw");
    refusal("ci", Some(&absent));
    assert!(!absent.exists());
}

#[test]
fn inconsistent_identity_keys_are_refused() {
    let dir = private_dir();
    let wallet = wallet(&dir);
    assert!(refusal("mismatch", Some(&wallet)).contains("does not match"));
    assert!(refusal("short", Some(&wallet)).contains("32-byte seed"));
}

#[test]
fn seed_files_accept_only_the_publisher_formats() {
    let dir = private_dir();
    let path = dir.path().join("key");
    let hex = format!("ed25519-seed:{}", "07".repeat(32));
    for good in [SEED.to_vec(), hex.clone().into(), format!("{hex}\n").into()] {
        write(&path, &good, 0o600);
        assert_eq!(*load_seed_file(&path).unwrap(), SEED);
    }
    for bad in [
        String::new(),
        "07".repeat(32),
        format!("{hex}\n\n"),
        format!("{hex}0"),
        format!("ed25519-seed:{}", "AA".repeat(32)),
        "x".repeat(31),
        "x".repeat(200),
    ] {
        write(&path, bad.as_bytes(), 0o600);
        let error = file_refusal(&path);
        assert!(error.contains("32 raw bytes"), "{bad:?}: {error}");
    }
}

#[test]
fn seed_files_must_be_protected_regular_files() {
    let dir = private_dir();
    let path = dir.path().join("key");
    for mode in [0o640, 0o604, 0o610] {
        write(&path, &SEED, mode);
        assert!(file_refusal(&path).contains("0600"));
    }
    write(&path, &SEED, 0o400);
    load_seed_file(&path).unwrap();

    let link = dir.path().join("link");
    symlink(&path, &link).unwrap();
    assert!(file_refusal(&link).contains("symlink"));
    let hard = dir.path().join("hard");
    fs::hard_link(&path, &hard).unwrap();
    assert!(file_refusal(&hard).contains("one link"));
    assert!(file_refusal(dir.path()).contains("regular file"));
    assert!(file_refusal(&dir.path().join("none")).contains("missing"));
}

#[test]
fn new_seed_files_are_private_and_replace_nothing() {
    let dir = private_dir();
    let path = dir.path().join("key");
    write_seed_file(&path, &SEED).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(write_seed_file(&path, &OTHER).is_err());
    assert_eq!(*load_seed_file(&path).unwrap(), SEED);

    let open = dir.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(write_seed_file(&open.join("key"), &SEED).is_err());
    assert!(!open.join("key").exists());
}

#[test]
fn prefixes_reach_any_identity_name() {
    assert_eq!(
        Reference::parse("wallet:file:odd").unwrap(),
        Reference::Wallet("file:odd")
    );
    assert_eq!(
        Reference::parse("file:wallet:x").unwrap(),
        Reference::File(Path::new("wallet:x"))
    );
}

#[test]
fn unknown_schemes_require_an_explicit_wallet_prefix() {
    let error = Reference::parse("tpm:x").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unrecognized signer reference scheme")
    );
    assert_eq!(
        Reference::parse("wallet:tpm:x").unwrap(),
        Reference::Wallet("tpm:x")
    );
    assert_eq!(
        Reference::parse("wallet:foo:bar").unwrap(),
        Reference::Wallet("foo:bar")
    );
}
