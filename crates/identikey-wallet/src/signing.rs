//! Resolve an explicit reference to one Ed25519 signer.
//!
//! A reference is `NAME` or `wallet:NAME` for an identity in the wallet, or
//! `file:PATH` for a protected seed file. Resolution is local. It never uses
//! the active identity and never tries a second source.
//!
//! Seed files have the format and the checks of `mjolnir-blob-publish`: a
//! regular file, owned by this user, mode 0600 or stricter, one link, holding
//! 32 raw bytes or `ed25519-seed:` plus 64 lowercase hex digits.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use identikey_auth::{Signer as _, SoftwareSigner};
use zeroize::Zeroizing;

use crate::{BasicIdentity, Wallet};

/// Names the wallet file when a caller gives no path.
pub const WALLET_PATH_ENV: &str = "IDENTIKEY_WALLET";

const SEED_PREFIX: &[u8] = b"ed25519-seed:";
const SEED_FORMAT: &str = "key file must be 32 raw bytes or ed25519-seed plus 64 hex digits";

/// Where a reference points. Parsing opens nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reference<'a> {
    Wallet(&'a str),
    File(&'a Path),
}

impl<'a> Reference<'a> {
    /// `file:PATH`, `wallet:NAME`, or a bare wallet identity name.
    pub fn parse(text: &'a str) -> Result<Self> {
        if let Some(path) = text.strip_prefix("file:") {
            if path.is_empty() {
                bail!("file: needs a path");
            }
            return Ok(Self::File(Path::new(path)));
        }
        let name = if let Some(name) = text.strip_prefix("wallet:") {
            name
        } else if let Some((scheme, _)) = text.split_once(':') {
            bail!("unrecognized signer reference scheme {scheme:?}; use wallet:NAME or file:PATH");
        } else {
            text
        };
        if name.is_empty() {
            bail!("a signer reference needs an identity name or file:PATH");
        }
        Ok(Self::Wallet(name))
    }
}

/// Open the signer that `reference` names, or fail.
///
/// The wallet is `wallet_path`, else `IDENTIKEY_WALLET`, else the platform
/// default. A `file:` reference opens no wallet. With `non_interactive` nothing
/// prompts: the wallet key comes from the credential provider or the password
/// from `IDENTIKEY_WALLET_PASSWORD`.
pub fn resolve(
    reference: &str,
    wallet_path: Option<&Path>,
    non_interactive: bool,
) -> Result<SoftwareSigner> {
    let name = match Reference::parse(reference)? {
        Reference::File(path) => {
            let seed = load_seed_file(path)?;
            return Ok(SoftwareSigner::from_ed25519_seed(*seed));
        }
        Reference::Wallet(name) => name,
    };
    let path = match wallet_path {
        Some(path) => path.to_path_buf(),
        None => match std::env::var_os(WALLET_PATH_ENV) {
            Some(path) => PathBuf::from(path),
            None => Wallet::<BasicIdentity>::default_path()?,
        },
    };
    let wallet = Wallet::<BasicIdentity>::load_existing(&path, non_interactive)?;
    let identity = wallet.data.identities.get(name).ok_or_else(|| {
        anyhow!("Identity '{name}' not found in the wallet (use file:PATH for a key file)")
    })?;
    identity_signer(identity).with_context(|| format!("Identity '{name}' cannot sign"))
}

/// The Ed25519 signer of one identity. Refuses a secret that does not match
/// the stored public key.
pub fn identity_signer(identity: &BasicIdentity) -> Result<SoftwareSigner> {
    let seed = identity_seed(identity)?;
    Ok(SoftwareSigner::from_ed25519_seed(*seed))
}

/// The Ed25519 seed of one identity, checked against its public key.
pub fn identity_seed(identity: &BasicIdentity) -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0u8; 32]);
    if identity.ed25519.secret.len() != seed.len() {
        bail!("its Ed25519 secret is not a 32-byte seed");
    }
    seed.copy_from_slice(&identity.ed25519.secret);
    let derived = SoftwareSigner::from_ed25519_seed(*seed).classical_public_key();
    if derived.bytes != identity.ed25519.public {
        bail!("its Ed25519 secret does not match its public key");
    }
    Ok(seed)
}

/// Read one protected seed file. Errors never contain its contents.
#[cfg(unix)]
pub fn load_seed_file(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::Errno;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    if path.as_os_str().is_empty() || path == Path::new("-") {
        bail!("{SEED_FORMAT}");
    }
    // Check the open descriptor, so the file cannot change under the checks.
    // NONBLOCK keeps a FIFO from hanging the open.
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| match error {
            Errno::LOOP => anyhow!("key file must be a regular file, not a symlink"),
            Errno::NOENT => anyhow!("key file is missing"),
            _ => anyhow!("key file could not be opened"),
        })?,
    );
    let meta = file
        .metadata()
        .map_err(|_| anyhow!("key file could not be read"))?;
    if !meta.file_type().is_file() {
        bail!("key file must be a regular file, not a symlink");
    }
    if meta.mode() & 0o077 != 0 {
        bail!("key file must be mode 0600 or stricter");
    }
    if meta.nlink() != 1 {
        bail!("key file must have exactly one link");
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        bail!("key file must be owned by this user");
    }
    // Capacity covers the read limit, so no unzeroed copy is left by growth.
    let mut bytes = Zeroizing::new(Vec::with_capacity(128));
    file.take(81)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("key file could not be read"))?;
    parse_seed(&bytes)
}

#[cfg(not(unix))]
pub fn load_seed_file(_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    bail!("key files need Unix ownership and mode checks; use a wallet identity")
}

fn parse_seed(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0u8; 32]);
    if bytes.len() == seed.len() {
        seed.copy_from_slice(bytes);
        return Ok(seed);
    }
    let digits = bytes
        .strip_suffix(b"\n")
        .unwrap_or(bytes)
        .strip_prefix(SEED_PREFIX)
        .filter(|digits| digits.len() == 64)
        .ok_or_else(|| anyhow!("{SEED_FORMAT}"))?;
    for (byte, pair) in seed.iter_mut().zip(digits.chunks_exact(2)) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(seed)
}

fn nibble(digit: u8) -> Result<u8> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => bail!("{SEED_FORMAT}"),
    }
}

/// Write a new seed file, mode 0600, in a directory that is yours and mode
/// 0700. Never replaces anything.
#[cfg(unix)]
pub fn write_seed_file(path: &Path, seed: &[u8; 32]) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let dir = std::fs::metadata(parent(path)).map_err(|_| anyhow!("key directory is missing"))?;
    if !dir.is_dir() || dir.mode() & 0o077 != 0 || dir.uid() != rustix::process::geteuid().as_raw()
    {
        bail!("key directory must be yours and mode 0700");
    }
    let mut text = Zeroizing::new(Vec::with_capacity(SEED_PREFIX.len() + 65));
    text.extend_from_slice(SEED_PREFIX);
    for byte in seed {
        for nibble in [byte >> 4, byte & 15] {
            text.push(b"0123456789abcdef"[usize::from(nibble)]);
        }
    }
    text.push(b'\n');
    write_new(path, &text, 0o600)
}

#[cfg(not(unix))]
pub fn write_seed_file(_path: &Path, _seed: &[u8; 32]) -> Result<()> {
    bail!("key files need Unix ownership and mode checks; use a wallet identity")
}

/// Write a new world-readable file. Never replaces anything.
pub fn write_public_file(path: &Path, bytes: &[u8]) -> Result<()> {
    write_new(path, bytes, 0o644)
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// `create_new` fails if the name exists in any form, including a dangling
/// symlink. A failed write removes only the file this call created.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::AlreadyExists => {
            anyhow!("output already exists; nothing was overwritten")
        }
        _ => anyhow!("output could not be written"),
    })?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    #[cfg(unix)]
    let written = written.and_then(|()| File::open(parent(path))?.sync_all());
    written.map_err(|_| {
        let _ = std::fs::remove_file(path);
        anyhow!("output could not be written")
    })
}
