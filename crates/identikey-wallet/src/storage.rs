//! Wallet file management with credential provider integration.

use anyhow::{Context as _, Result, anyhow};
#[cfg(feature = "prompt")]
use dialoguer::Password;
use directories::ProjectDirs;
use identikey_secret::{SealedSecret, SecretId, SecretMeta, SecretStore};
use rand::RngCore;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use super::credential::{CredentialProvider, default_provider_for};
use super::envelope::WalletIdentity;
use super::format::{
    WalletData, decrypt_wallet_with_key, derive_key, encrypt_wallet_with_key, extract_salt,
};

/// Get password from env var or interactive prompt
#[cfg(feature = "prompt")]
fn get_password(prompt: &str, env_var: &str) -> Result<String> {
    if let Ok(password) = std::env::var(env_var) {
        return Ok(password);
    }
    Ok(Password::new().with_prompt(prompt).interact()?)
}

/// Without the `prompt` feature there is no terminal to ask: the env var or an error.
#[cfg(not(feature = "prompt"))]
fn get_password(_prompt: &str, env_var: &str) -> Result<String> {
    std::env::var(env_var).map_err(|_| {
        anyhow!("No wallet password supplied: use Wallet::open or Wallet::create, or set {env_var}")
    })
}

#[cfg(not(feature = "prompt"))]
fn get_password_with_confirm(env_var: &str) -> Result<String> {
    get_password("", env_var)
}

/// Get password with confirmation from env var or interactive prompts
#[cfg(feature = "prompt")]
fn get_password_with_confirm(env_var: &str) -> Result<String> {
    if let Ok(password) = std::env::var(env_var) {
        return Ok(password);
    }

    let pass1 = Password::new()
        .with_prompt("New wallet password")
        .interact()?;
    let pass2 = Password::new().with_prompt("Confirm password").interact()?;

    if pass1 != pass2 {
        anyhow::bail!("Passwords do not match");
    }

    Ok(pass1)
}

/// The cached wallet key, if the provider has a usable one. With
/// `non_interactive` the macOS keychain may not show an access dialog.
fn cached_key(provider: &dyn CredentialProvider, non_interactive: bool) -> Option<[u8; 32]> {
    #[cfg(target_os = "macos")]
    let _no_dialog = if non_interactive {
        use security_framework::os::macos::keychain::SecKeychain;
        Some(SecKeychain::disable_user_interaction().ok()?)
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let _ = non_interactive;
    provider.get_key().ok().flatten()
}

pub struct Wallet<I: WalletIdentity> {
    pub data: WalletData<I>,
    path: PathBuf,
    key: [u8; 32],
    salt: [u8; 32],
    /// False until a real key is set. A wallet without one must not be written.
    keyed: bool,
    /// Set for an IKEYW v3 file. `key` is then the random wallet key and
    /// `persist` rewrites the body under the stored header.
    bound_header: Option<Vec<u8>>,
    slot_infos: Vec<crate::slots::SlotInfo>,
}

impl<I: WalletIdentity> Drop for Wallet<I> {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl<I: WalletIdentity> Wallet<I> {
    /// Load wallet, using cached key from provider or prompting for password
    pub fn load(override_path: Option<&str>) -> Result<Self> {
        let path = Self::resolve_path(override_path)?;
        let provider = default_provider_for(&path, I::PARAMS);
        Self::load_with_provider(override_path, provider.as_ref())
    }

    /// Load wallet with explicit credential provider (for testing)
    pub fn load_with_provider(
        override_path: Option<&str>,
        provider: &dyn CredentialProvider,
    ) -> Result<Self> {
        let path = Self::resolve_path(override_path)?;

        if !path.exists() {
            // New wallet: generate fresh salt, key will be set on first save
            let mut salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut salt);
            return Ok(Self {
                data: WalletData::new(),
                path,
                key: [0u8; 32], // Placeholder, will be set on save
                salt,
                keyed: false,
                bound_header: None,
                slot_infos: Vec::new(),
            });
        }

        let encrypted = fs::read(&path)
            .with_context(|| format!("Failed to read wallet from {}", path.display()))?;

        let salt = extract_salt(&encrypted, I::PARAMS)?;

        // Try cached key from provider first
        if let Ok(Some(key)) = provider.get_key() {
            if let Ok(data) = decrypt_wallet_with_key(&encrypted, &key, I::PARAMS) {
                return Ok(Self {
                    data,
                    path,
                    key,
                    salt,
                    keyed: true,
                    bound_header: None,
                    slot_infos: Vec::new(),
                });
            }
            // Cached key didn't work (different wallet?), fall through to password prompt
        }

        // No cached key or it was invalid, get password from env or prompt
        let password = get_password("Wallet password", I::PARAMS.env_password)?;
        let key = derive_key(&password, &salt)?;
        let data = decrypt_wallet_with_key(&encrypted, &key, I::PARAMS)
            .context("Failed to decrypt wallet (wrong password?)")?;

        // Cache the derived key for next time
        if let Err(e) = provider.store_key(&key) {
            eprintln!("Warning: couldn't cache key in {}: {e}", provider.name());
        }

        Ok(Self {
            data,
            path,
            key,
            salt,
            keyed: true,
            bound_header: None,
            slot_infos: Vec::new(),
        })
    }

    /// Load a wallet that must already exist, in either file version.
    ///
    /// Takes the key from the credential provider, else the password from the
    /// application's environment variable, else a prompt. With
    /// `non_interactive` it fails instead of prompting and caches nothing.
    pub fn load_existing(path: &std::path::Path, non_interactive: bool) -> Result<Self> {
        let encrypted = fs::read(path)
            .with_context(|| format!("Failed to read wallet from {}", path.display()))?;
        let password = || -> Result<Zeroizing<String>> {
            let env = I::PARAMS.env_password;
            if non_interactive && std::env::var(env).is_err() {
                anyhow::bail!("Wallet is locked and {env} is not set; refusing to prompt");
            }
            get_password("Wallet password", env).map(Zeroizing::new)
        };

        if encrypted.starts_with(b"IKEYW\x03") {
            return Self::open(path, password()?.as_str());
        }

        let salt = extract_salt(&encrypted, I::PARAMS)?;
        let provider = default_provider_for(path, I::PARAMS);
        let cached = cached_key(provider.as_ref(), non_interactive).and_then(|key| {
            let data = decrypt_wallet_with_key(&encrypted, &key, I::PARAMS).ok()?;
            Some((key, data))
        });
        let (key, data) = match cached {
            Some(opened) => opened,
            None => {
                let key = derive_key(password()?.as_str(), &salt)?;
                let data = decrypt_wallet_with_key(&encrypted, &key, I::PARAMS)
                    .context("Failed to decrypt wallet (wrong password?)")?;
                if !non_interactive && let Err(e) = provider.store_key(&key) {
                    eprintln!("Warning: couldn't cache key in {}: {e}", provider.name());
                }
                (key, data)
            }
        };
        Ok(Self {
            data,
            path: path.to_path_buf(),
            key,
            salt,
            keyed: true,
            bound_header: None,
            slot_infos: Vec::new(),
        })
    }

    /// Create a new wallet file at `path`, encrypted under `password`.
    ///
    /// For applications that collect the password themselves. Never prompts and
    /// touches no environment variable or keychain. Refuses to replace an
    /// existing file.
    pub fn create(path: impl Into<PathBuf>, data: WalletData<I>, password: &str) -> Result<Self> {
        let path = path.into();
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = derive_key(password, &salt)?;
        let wallet = Self {
            data,
            path,
            key,
            salt,
            keyed: true,
            bound_header: None,
            slot_infos: Vec::new(),
        };
        let encrypted = encrypt_wallet_with_key(&wallet.data, &wallet.key, &salt, I::PARAMS)?;
        write_new_secret_file(&wallet.path, &encrypted).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow!("A wallet already exists at {}", wallet.path.display())
            } else {
                anyhow!("Failed to write wallet to {}: {e}", wallet.path.display())
            }
        })?;
        Ok(wallet)
    }

    /// Open the wallet file at `path` with `password`. Never prompts and
    /// touches no environment variable or keychain.
    pub fn open(path: impl Into<PathBuf>, password: &str) -> Result<Self> {
        let path = path.into();
        let encrypted = fs::read(&path)
            .with_context(|| format!("Failed to read wallet from {}", path.display()))?;
        if encrypted.len() >= 6 && encrypted[5] == 3 {
            let opened = crate::slots::open_password(&encrypted, &password, I::PARAMS)
                .map_err(|e| anyhow!(e.to_string()))?;
            return Ok(Self {
                data: opened.data,
                path,
                key: opened.wallet_key,
                salt: [0u8; 32],
                keyed: true,
                bound_header: Some(opened.header),
                slot_infos: opened.slots,
            });
        }
        let salt = extract_salt(&encrypted, I::PARAMS)?;
        let key = derive_key(password, &salt)?;
        let data = decrypt_wallet_with_key(&encrypted, &key, I::PARAMS)
            .context("Failed to decrypt wallet (wrong password?)")?;
        Ok(Self {
            data,
            path,
            key,
            salt,
            keyed: true,
            bound_header: None,
            slot_infos: Vec::new(),
        })
    }

    /// Write the wallet back to its file under the key it was opened with.
    /// Never prompts and touches no keychain.
    pub fn persist(&self) -> Result<()> {
        if !self.keyed {
            anyhow::bail!("Wallet has no encryption key yet; refusing to write it");
        }
        let encrypted = if let Some(header) = &self.bound_header {
            crate::slots::reseal(&self.data, &self.key, header, I::PARAMS)
                .map_err(|e| anyhow!(e.to_string()))?
        } else {
            encrypt_wallet_with_key(&self.data, &self.key, &self.salt, I::PARAMS)?
        };
        write_secret_file(&self.path, &encrypted)
            .with_context(|| format!("Failed to write wallet to {}", self.path.display()))
    }

    /// Seal `value` into this wallet. Call [`Self::save`] to write it.
    ///
    /// The secret is stored next to the identikey, inside the same encrypted
    /// file. Unlocking the wallet reveals it. This is not a redeem grant.
    pub fn insert_secret(&mut self, label: &str, value: &[u8]) -> Result<SecretId> {
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.data
            .secrets
            .insert(label, value, created_at)
            .map_err(|e| anyhow!("{e}"))
    }

    /// A sealed secret held by this wallet.
    #[must_use]
    pub fn secret(&self, id: &SecretId) -> Option<&SealedSecret> {
        self.data.secrets.get(id)
    }

    /// Labels and commitments. Values are omitted.
    #[must_use]
    pub fn secret_meta(&self) -> Vec<SecretMeta> {
        self.data.secrets.list()
    }

    /// Drop a secret from memory. Call [`Self::save`] to drop it from disk.
    pub fn remove_secret(&mut self, id: &SecretId) -> bool {
        self.data.secrets.remove(id)
    }

    /// Save wallet to disk
    pub fn save(&mut self, is_new: bool) -> Result<()> {
        let provider = default_provider_for(&self.path, I::PARAMS);
        self.save_with_provider(is_new, provider.as_ref())
    }

    /// Save wallet with explicit provider (for testing)
    pub fn save_with_provider(
        &mut self,
        is_new: bool,
        provider: &dyn CredentialProvider,
    ) -> Result<()> {
        let (key, salt) = if is_new {
            // New wallet: get password from env or prompt with confirmation
            let password = get_password_with_confirm(I::PARAMS.env_password)?;

            let mut salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut salt);
            let key = derive_key(&password, &salt)?;

            // Update self with new key/salt
            self.key = key;
            self.salt = salt;
            self.keyed = true;

            // Cache for future use
            if let Err(e) = provider.store_key(&key) {
                eprintln!("Warning: couldn't cache key in {}: {e}", provider.name());
            }

            (key, salt)
        } else {
            // Existing wallet: use the key set during load. A wallet that never
            // got one would be written under the all-zero placeholder.
            if !self.keyed {
                anyhow::bail!("Wallet has no encryption key yet; save it as new first");
            }
            (self.key, self.salt)
        };

        let encrypted = encrypt_wallet_with_key(&self.data, &key, &salt, I::PARAMS)?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        write_secret_file(&self.path, &encrypted)
            .with_context(|| format!("Failed to write wallet to {}", self.path.display()))?;

        Ok(())
    }

    fn resolve_path(override_path: Option<&str>) -> Result<PathBuf> {
        match override_path {
            Some(p) => Ok(PathBuf::from(p)),
            None => Self::default_path(),
        }
    }

    /// Platform-specific default wallet path, per `WalletParams`:
    ///   macOS:   ~/Library/Application Support/<qual>.<org>.<app>/
    ///   Linux:   ~/.local/share/<app>/
    ///   Windows: C:\Users\<user>\AppData\Roaming\<org>\<app>\
    pub fn default_path() -> Result<PathBuf> {
        let p = I::PARAMS;
        let dirs = ProjectDirs::from(p.dir_qualifier, p.dir_organization, p.dir_application)
            .ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))?;
        Ok(dirs.data_dir().join(p.wallet_file_name))
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn is_new(&self) -> bool {
        self.data.identities.is_empty()
    }

    /// Construct a wallet directly from parts (for tests and migrations).
    pub fn from_parts(data: WalletData<I>, path: PathBuf, key: [u8; 32], salt: [u8; 32]) -> Self {
        Self {
            data,
            path,
            key,
            salt,
            keyed: true,
            bound_header: None,
            slot_infos: Vec::new(),
        }
    }

    /// Write a v3 file with one device slot. Writes nothing when the
    /// hardware secret does not agree. Does not fall back to a password file.
    pub fn create_bound(
        path: impl Into<PathBuf>,
        data: WalletData<I>,
        password: &str,
        hardware: &dyn identikey_auth::HardwareSecret,
    ) -> std::result::Result<Self, crate::slots::WalletError> {
        let path = path.into();
        let (encrypted, wallet_key, header, slots) =
            crate::slots::create_bound(&data, password, hardware, I::PARAMS)?;
        write_new_secret_file(&path, &encrypted).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                crate::slots::WalletError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("A wallet already exists at {}", path.display()),
                ))
            } else {
                crate::slots::WalletError::Io(e)
            }
        })?;
        Ok(Self {
            data,
            path,
            key: wallet_key,
            salt: [0u8; 32],
            keyed: true,
            bound_header: Some(header),
            slot_infos: slots,
        })
    }

    pub fn open_bound(
        path: impl Into<PathBuf>,
        password: &str,
        hardware: Option<&dyn identikey_auth::HardwareSecret>,
    ) -> std::result::Result<Self, crate::slots::WalletError> {
        let path = path.into();
        let encrypted = fs::read(&path).map_err(crate::slots::WalletError::Io)?;
        let opened = crate::slots::open_bound(&encrypted, password, hardware, I::PARAMS)?;
        Ok(Self {
            data: opened.data,
            path,
            key: opened.wallet_key,
            salt: [0u8; 32],
            keyed: true,
            bound_header: if opened.header.is_empty() {
                None
            } else {
                Some(opened.header)
            },
            slot_infos: opened.slots,
        })
    }

    pub fn export_backup(
        &self,
        dest: impl AsRef<std::path::Path>,
        backup_password: &str,
    ) -> std::result::Result<(), crate::slots::WalletError> {
        let bytes = crate::slots::export_backup(&self.data, backup_password, I::PARAMS)?;
        write_new_secret_file(dest.as_ref(), &bytes).map_err(crate::slots::WalletError::Io)
    }

    pub fn slots(&self) -> &[crate::slots::SlotInfo] {
        &self.slot_infos
    }
}

/// Write a file containing secret material with restrictive permissions.
///
/// On Unix the file is created with mode 0o600 atomically (no read window where
/// the file is world-readable). On other platforms falls back to a plain write
/// — callers should document the lack of OS-level protection there.
pub fn write_secret_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    let tmp_path = write_secret_temp(path, contents)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Like [`write_secret_file`], but fails with `AlreadyExists` instead of
/// replacing a file. The check and the placement are one atomic step.
pub fn write_new_secret_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    let tmp_path = write_secret_temp(path, contents)?;
    // A hard link never replaces its target, unlike rename.
    let linked = fs::hard_link(&tmp_path, path);
    let _ = fs::remove_file(&tmp_path);
    linked
}

/// Write `contents` to a synced, owner-only temp file beside `path`.
fn write_secret_temp(path: &std::path::Path, contents: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    // Atomic write via temp file in the same directory + rename.
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
    })?;
    let tmp_path = dir.join(format!(".{}.tmp", file_name.to_string_lossy()));

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }

    Ok(tmp_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::basic::tests::test_identity;
    use crate::credential::MemoryProvider;
    use crate::{BasicIdentity, IDENTIKEY_PARAMS};
    use tempfile::NamedTempFile;

    fn create_test_wallet() -> (NamedTempFile, [u8; 32], [u8; 32]) {
        let key = [0x42u8; 32];
        let salt = [0x24u8; 32];

        let mut data: WalletData<BasicIdentity> = WalletData::new();
        data.identities
            .insert("test-identity".to_string(), test_identity(0x11));

        let encrypted = encrypt_wallet_with_key(&data, &key, &salt, &IDENTIKEY_PARAMS).unwrap();
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), encrypted).unwrap();

        (file, key, salt)
    }

    #[test]
    fn test_load_with_cached_key() {
        let (file, key, _salt) = create_test_wallet();
        let provider = MemoryProvider::with_key(key);

        let wallet: Wallet<BasicIdentity> =
            Wallet::load_with_provider(Some(file.path().to_str().unwrap()), &provider).unwrap();

        assert!(wallet.data.identities.contains_key("test-identity"));
    }

    #[test]
    fn test_load_caches_key_after_decrypt() {
        let (file, _key, salt) = create_test_wallet();

        let password = "test-password";
        let derived_key = derive_key(password, &salt).unwrap();

        // Re-encrypt with password-derived key
        let mut data: WalletData<BasicIdentity> = WalletData::new();
        data.identities
            .insert("test".to_string(), test_identity(0x77));
        let encrypted =
            encrypt_wallet_with_key(&data, &derived_key, &salt, &IDENTIKEY_PARAMS).unwrap();
        std::fs::write(file.path(), encrypted).unwrap();

        let provider_with_key = MemoryProvider::with_key(derived_key);
        let wallet: Wallet<BasicIdentity> =
            Wallet::load_with_provider(Some(file.path().to_str().unwrap()), &provider_with_key)
                .unwrap();

        assert!(wallet.data.identities.contains_key("test"));
    }

    #[test]
    fn create_open_persist_without_prompts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.ikeyw");

        let mut data: WalletData<BasicIdentity> = WalletData::new();
        data.identities
            .insert("main".to_string(), test_identity(0x31));
        Wallet::create(&path, data, "a password").unwrap();

        // A second create must not replace the first wallet.
        let before = std::fs::read(&path).unwrap();
        let err = Wallet::<BasicIdentity>::create(&path, WalletData::new(), "other")
            .err()
            .unwrap();
        assert!(err.to_string().contains("already exists"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!dir.path().join(".wallet.ikeyw.tmp").exists());

        assert!(Wallet::<BasicIdentity>::open(&path, "wrong").is_err());
        let mut wallet: Wallet<BasicIdentity> = Wallet::open(&path, "a password").unwrap();
        wallet
            .data
            .identities
            .insert("second".to_string(), test_identity(0x32));
        wallet.persist().unwrap();

        let reopened: Wallet<BasicIdentity> = Wallet::open(&path, "a password").unwrap();
        assert_eq!(reopened.data.identities.len(), 2);
    }

    #[test]
    fn a_wallet_without_a_key_is_never_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.ikeyw");
        let provider = MemoryProvider::new();
        let mut wallet: Wallet<BasicIdentity> =
            Wallet::load_with_provider(Some(path.to_str().unwrap()), &provider).unwrap();
        assert!(wallet.save_with_provider(false, &provider).is_err());
        assert!(wallet.persist().is_err());
        assert!(!path.exists());
    }

    #[test]
    fn test_save_with_provider() {
        let provider = MemoryProvider::with_key([0x42u8; 32]);
        let file = NamedTempFile::new().unwrap();

        let mut wallet: Wallet<BasicIdentity> = Wallet::from_parts(
            WalletData::new(),
            file.path().to_path_buf(),
            [0x42u8; 32],
            [0x24u8; 32],
        );

        wallet
            .data
            .identities
            .insert("new-identity".to_string(), test_identity(0x55));

        // Save without password prompt (not new)
        wallet.save_with_provider(false, &provider).unwrap();

        let reloaded: Wallet<BasicIdentity> =
            Wallet::load_with_provider(Some(file.path().to_str().unwrap()), &provider).unwrap();

        assert!(reloaded.data.identities.contains_key("new-identity"));
    }
}
