//! `ikey` — IdentiKey identity wallet CLI.
//!
//! Manages a password-encrypted wallet of cryptographic identities
//! (Ed25519 + optional ML-DSA-87), usable by any IdentiKey application.

mod group;

use anyhow::{Result, anyhow, bail};
use clap::{Parser, Subcommand};
use identikey_wallet::{
    BasicIdentity, KeyPair, SecretId, Wallet, WalletIdentity as _, default_provider_for,
};
use std::io::{IsTerminal, Read, Write};

type IkeyWallet = Wallet<BasicIdentity>;

#[derive(Parser)]
#[command(name = "ikey", version, about = "IdentiKey identity wallet")]
struct Cli {
    /// Wallet file path (default: platform data dir)
    #[arg(long, global = true, env = "IDENTIKEY_WALLET")]
    wallet: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage identities in the wallet
    #[command(subcommand)]
    Identity(IdentityCommand),
    /// Manage the wallet itself (lock/unlock/status)
    #[command(subcommand)]
    Wallet(WalletCommand),
    /// Manage opaque secrets stored in the wallet
    #[command(subcommand)]
    Secret(SecretCommand),
    /// Found, read, and run a governed group (identikey-group-service-v1)
    Group(Box<group::GroupArgs>),
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Create a new identity
    New {
        /// Identity name
        #[arg(long, default_value = "default")]
        name: String,
        /// Skip the ML-DSA-87 post-quantum keypair (Ed25519 only)
        #[arg(long)]
        no_pq: bool,
    },
    /// List identities
    List,
    /// Show an identity (public material only)
    Show {
        /// Identity name (default: active identity)
        name: Option<String>,
    },
    /// Write one identity as `ur:envelope/…` (includes secret keys)
    Export {
        /// Identity name (default: active identity)
        name: Option<String>,
    },
    /// Set the active identity
    Use { name: String },
    /// Delete an identity
    Delete { name: String },
}

#[derive(Subcommand)]
enum WalletCommand {
    /// Unlock the wallet (prompt for password, cache the key)
    Unlock,
    /// Lock the wallet (clear the cached key)
    Lock,
    /// Show wallet status
    Status,
    /// Print the wallet file path
    Path,
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Seal a secret into the wallet. The value is read from stdin, or prompted when stdin is a terminal.
    Add {
        /// Label stored with the secret (no slash, no NUL)
        #[arg(long)]
        label: String,
    },
    /// List secrets. Values are omitted.
    List,
    /// Show one secret. The value is omitted unless --reveal is set.
    Show {
        /// Secret id
        id: String,
        /// Write the secret bytes to stdout and nothing else
        #[arg(long)]
        reveal: bool,
    },
    /// Remove a secret and save the wallet
    Remove {
        /// Secret id
        id: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Identity(cmd) => identity_command(cmd, cli.wallet.as_deref()),
        Command::Wallet(cmd) => wallet_command(cmd, cli.wallet.as_deref()),
        Command::Secret(cmd) => secret_command(cmd, cli.wallet.as_deref()),
        Command::Group(args) => group::run(*args, cli.wallet.as_deref()),
    }
}

fn identity_command(cmd: IdentityCommand, wallet_path: Option<&str>) -> Result<()> {
    match cmd {
        IdentityCommand::New { name, no_pq } => {
            let mut wallet = IkeyWallet::load(wallet_path)?;
            if wallet.data.identities.contains_key(&name) {
                bail!("Identity '{name}' already exists");
            }
            let is_new = wallet.is_new();

            let sk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
            let created_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let mut identity = BasicIdentity::new(
                created_at,
                sk.verifying_key().to_bytes().to_vec(),
                sk.to_bytes().to_vec(),
            );

            if !no_pq {
                use fips204::traits::SerDes;
                let (pk, sk) = fips204::ml_dsa_87::try_keygen()
                    .map_err(|e| anyhow!("ml-dsa-87 keygen: {e}"))?;
                identity.ml_dsa = Some(KeyPair {
                    public: pk.into_bytes().to_vec(),
                    secret: sk.into_bytes().to_vec(),
                });
            }

            let fingerprint = identity.fingerprint_b58();
            wallet.data.identities.insert(name.clone(), identity);
            if wallet.data.active_identity.is_none() {
                wallet.data.active_identity = Some(name.clone());
            }
            wallet.save(is_new)?;
            println!("Created identity '{name}'");
            println!("Fingerprint: {fingerprint}");
            Ok(())
        }
        IdentityCommand::List => {
            let wallet = IkeyWallet::load(wallet_path)?;
            if wallet.data.identities.is_empty() {
                println!("No identities. Create one with `ikey identity new`.");
                return Ok(());
            }
            let mut names: Vec<&String> = wallet.data.identities.keys().collect();
            names.sort();
            for name in names {
                let id = &wallet.data.identities[name];
                let active = if wallet.data.active_identity.as_deref() == Some(name) {
                    " (active)"
                } else {
                    ""
                };
                let pq = if id.ml_dsa.is_some() { "+pq" } else { "" };
                println!("{name}{active}  {} {pq}", id.fingerprint_b58());
            }
            Ok(())
        }
        IdentityCommand::Show { name } => {
            let wallet = IkeyWallet::load(wallet_path)?;
            let name = match name.or_else(|| wallet.data.active_identity.clone()) {
                Some(n) => n,
                None => bail!("No identity specified and no active identity set"),
            };
            let id = wallet
                .data
                .identities
                .get(&name)
                .ok_or_else(|| anyhow!("Identity '{name}' not found"))?;
            println!("Name:        {name}");
            println!("Fingerprint: {}", id.fingerprint_b58());
            println!("Created:     {} (epoch seconds)", id.created_at);
            println!("Ed25519:     {} byte public key", id.ed25519.public.len());
            match &id.ml_dsa {
                Some(kp) => println!("ML-DSA-87:   {} byte public key", kp.public.len()),
                None => println!("ML-DSA-87:   (none)"),
            }
            Ok(())
        }
        IdentityCommand::Export { name } => {
            let wallet = IkeyWallet::load(wallet_path)?;
            let name = match name.or_else(|| wallet.data.active_identity.clone()) {
                Some(n) => n,
                None => bail!("No identity specified and no active identity set"),
            };
            let id = wallet
                .data
                .identities
                .get(&name)
                .ok_or_else(|| anyhow!("Identity '{name}' not found"))?;
            let envelope = id
                .to_envelope(&name)
                .map_err(|e| anyhow!("identity envelope: {e}"))?;
            let ur = identikey_wallet::to_ur(&envelope);
            if !ur.to_ascii_lowercase().starts_with("ur:envelope/") {
                bail!("export produced a non-envelope UR");
            }
            eprintln!("ur:envelope for '{name}' includes the secret key");
            println!("{ur}");
            Ok(())
        }
        IdentityCommand::Use { name } => {
            let mut wallet = IkeyWallet::load(wallet_path)?;
            if !wallet.data.identities.contains_key(&name) {
                bail!("Identity '{name}' not found");
            }
            wallet.data.active_identity = Some(name.clone());
            wallet.save(false)?;
            println!("Active identity: {name}");
            Ok(())
        }
        IdentityCommand::Delete { name } => {
            let mut wallet = IkeyWallet::load(wallet_path)?;
            if wallet.data.identities.remove(&name).is_none() {
                bail!("Identity '{name}' not found");
            }
            if wallet.data.active_identity.as_deref() == Some(&name) {
                wallet.data.active_identity = None;
            }
            wallet.save(false)?;
            println!("Deleted identity '{name}'");
            Ok(())
        }
    }
}

fn wallet_command(cmd: WalletCommand, wallet_path: Option<&str>) -> Result<()> {
    let path = match wallet_path {
        Some(p) => std::path::PathBuf::from(p),
        None => IkeyWallet::default_path()?,
    };
    let params = BasicIdentity::PARAMS;
    match cmd {
        WalletCommand::Unlock => {
            // Loading with the default provider prompts and caches the key.
            let wallet = IkeyWallet::load(wallet_path)?;
            if wallet.is_new() {
                println!("Wallet is empty; nothing to unlock. Create an identity first.");
            } else {
                println!("Wallet unlocked (key cached).");
            }
            Ok(())
        }
        WalletCommand::Lock => {
            let provider = default_provider_for(&path, params);
            provider.clear_key()?;
            println!(
                "Wallet locked (cached key cleared from {}).",
                provider.name()
            );
            Ok(())
        }
        WalletCommand::Status => {
            let provider = default_provider_for(&path, params);
            let cached = provider.get_key()?.is_some();
            println!("Wallet:   {}", path.display());
            println!("Exists:   {}", path.exists());
            println!("Provider: {}", provider.name());
            println!("Unlocked: {cached}");
            Ok(())
        }
        WalletCommand::Path => {
            println!("{}", path.display());
            Ok(())
        }
    }
}

fn secret_command(cmd: SecretCommand, wallet_path: Option<&str>) -> Result<()> {
    match cmd {
        SecretCommand::Add { label } => {
            let value = read_secret_value()?;
            let mut wallet = IkeyWallet::load(wallet_path)?;
            let is_new = wallet.is_new();
            let id = wallet.insert_secret(&label, &value)?;
            let commitment = wallet
                .secret(&id)
                .ok_or_else(|| anyhow!("secret '{id}' was not stored"))?
                .commitment();
            wallet.save(is_new)?;
            println!("Id:         {id}");
            println!("Label:      {label}");
            println!("Salt:       {}", hex::encode(commitment.salt));
            println!("Commitment: {}", hex::encode(commitment.commitment));
            Ok(())
        }
        SecretCommand::List => {
            let wallet = IkeyWallet::load(wallet_path)?;
            let meta = wallet.secret_meta();
            if meta.is_empty() {
                println!("No secrets.");
                return Ok(());
            }
            for item in meta {
                println!(
                    "{}  {}  {}",
                    item.id,
                    item.label,
                    hex::encode(item.commitment.commitment)
                );
            }
            Ok(())
        }
        SecretCommand::Show { id, reveal } => {
            let wallet = IkeyWallet::load(wallet_path)?;
            let id = SecretId::new(id)?;
            let secret = wallet
                .secret(&id)
                .ok_or_else(|| anyhow!("Secret '{id}' not found"))?;
            if reveal {
                let mut out = std::io::stdout().lock();
                out.write_all(secret.value())?;
                out.flush()?;
                return Ok(());
            }
            let commitment = secret.commitment();
            println!("Id:         {id}");
            println!("Label:      {}", secret.label());
            println!("Created:    {} (epoch seconds)", secret.created_at());
            println!("Salt:       {}", hex::encode(commitment.salt));
            println!("Commitment: {}", hex::encode(commitment.commitment));
            Ok(())
        }
        SecretCommand::Remove { id } => {
            let mut wallet = IkeyWallet::load(wallet_path)?;
            let id = SecretId::new(id)?;
            if !wallet.remove_secret(&id) {
                bail!("Secret '{id}' not found");
            }
            wallet.save(false)?;
            println!("Removed secret '{id}'");
            Ok(())
        }
    }
}

/// The largest value the store accepts. Kept in step with `identikey_secret::MAX_VALUE_LEN`.
const MAX_SECRET_LEN: usize = 64 * 1024;

fn read_secret_value() -> Result<Vec<u8>> {
    let stdin = std::io::stdin();
    let bytes = if stdin.is_terminal() {
        dialoguer::Password::new()
            .with_prompt("Secret value")
            .interact()?
            .into_bytes()
    } else {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut locked = stdin.lock();
        loop {
            let n = locked.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_SECRET_LEN {
                bail!("secret value is empty or too large");
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf
    };
    if bytes.is_empty() || bytes.len() > MAX_SECRET_LEN {
        bail!("secret value is empty or too large");
    }
    Ok(bytes)
}
