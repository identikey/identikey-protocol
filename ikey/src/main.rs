//! `ikey` — IdentiKey identity wallet CLI.
//!
//! Manages a password-encrypted wallet of cryptographic identities
//! (Ed25519 + optional ML-DSA-87), usable by any IdentiKey application.

mod cap;
mod group;

use anyhow::{Result, anyhow, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use identikey_auth::{Signer as _, SoftwareSigner};
use identikey_wallet::credential::MemoryProvider;
use identikey_wallet::{
    BasicIdentity, KeyPair, SecretId, Wallet, WalletIdentity as _, default_provider_for, signing,
};
use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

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
    #[command(visible_alias = "id")]
    Identity(IdentityArgs),
    /// Issue, inspect, and verify capability tokens offline
    #[command(visible_alias = "cap")]
    Capability(CapabilityArgs),
    /// Manage the wallet itself (lock/unlock/status)
    #[command(subcommand)]
    Wallet(WalletCommand),
    /// Manage opaque secrets stored in the wallet
    #[command(subcommand)]
    Secret(SecretCommand),
    /// Found, read, and run a governed group (identikey-group-service-v1)
    Group(Box<group::GroupArgs>),
    /// Run the offline publication owner tool installed beside this program
    ///
    /// Arguments go to `mjolnir-blob-authority` unchanged. It is never looked
    /// up on PATH. Put `--wallet` before the first argument.
    #[command(visible_alias = "auth", disable_help_flag = true)]
    Authority {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Args)]
struct IdentityArgs {
    /// Fail instead of prompting. The password comes from
    /// IDENTIKEY_WALLET_PASSWORD
    #[arg(long, global = true)]
    non_interactive: bool,

    #[command(subcommand)]
    command: IdentityCommand,
}

#[derive(Args)]
struct CapabilityArgs {
    /// Fail instead of prompting. The password comes from
    /// IDENTIKEY_WALLET_PASSWORD
    #[arg(long, global = true)]
    non_interactive: bool,

    #[command(subcommand)]
    command: cap::CapCommand,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum KeyRole {
    /// Owns the namespace named in the output
    Owner,
    /// A publishing key that an owner lists in an authority
    Ci,
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Create a new identity in the wallet, or a new key file
    New {
        /// Identity name (default: "default")
        #[arg(value_name = "NAME")]
        name: Option<String>,
        /// Identity name, as an option
        #[arg(long = "name", value_name = "NAME", conflicts_with = "name")]
        name_option: Option<String>,
        /// Write a new Ed25519 key file and leave the wallet alone. The
        /// directory must be yours and mode 0700
        #[arg(long, value_name = "PATH", conflicts_with_all = ["name", "name_option"])]
        file: Option<PathBuf>,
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
    /// Write the public key and namespace as JSON
    Public {
        /// NAME, wallet:NAME or file:PATH. Never defaults to the active identity
        #[arg(value_name = "REF")]
        reference: String,
        /// Also write a new file. An existing one is never replaced
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// What the key is for
        #[arg(long, value_enum, default_value = "owner")]
        role: KeyRole,
    },
    /// Export the SECRET keys of one identity. Requires --secret
    Export {
        /// Identity name (default: active identity)
        name: Option<String>,
        /// Confirm that secret keys leave the wallet. Prints `ur:envelope/…`
        #[arg(long)]
        secret: bool,
        /// Write only the Ed25519 key, to a new key file, and print no secret
        #[arg(long, value_name = "PATH", requires = "secret")]
        file: Option<PathBuf>,
    },
    /// Copy an Ed25519 key file into the wallet. The file is kept
    Import {
        /// New identity name
        name: String,
        /// Key file, mode 0600
        #[arg(long, value_name = "PATH")]
        file: PathBuf,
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
        Command::Identity(args) => {
            identity_command(args.command, cli.wallet.as_deref(), args.non_interactive)
        }
        Command::Capability(args) => cap::run(
            args.command,
            cli.wallet.as_deref().map(Path::new),
            args.non_interactive,
        ),
        Command::Wallet(cmd) => wallet_command(cmd, cli.wallet.as_deref()),
        Command::Secret(cmd) => secret_command(cmd, cli.wallet.as_deref()),
        Command::Group(args) => group::run(*args, cli.wallet.as_deref()),
        Command::Authority { args } => authority_command(&args, cli.wallet.as_deref()),
    }
}

/// A wallet and whether its file has yet to be created.
struct OpenWallet {
    wallet: IkeyWallet,
    is_new: bool,
    non_interactive: bool,
}

impl OpenWallet {
    fn load(wallet_path: Option<&str>, non_interactive: bool) -> Result<Self> {
        let path = match wallet_path {
            Some(path) => PathBuf::from(path),
            None => IkeyWallet::default_path()?,
        };
        let is_new = !path.try_exists()?;
        let wallet = if is_new {
            IkeyWallet::load(wallet_path)?
        } else {
            IkeyWallet::load_existing(&path, non_interactive)?
        };
        Ok(Self {
            wallet,
            is_new,
            non_interactive,
        })
    }

    fn save(&mut self) -> Result<()> {
        if !self.is_new {
            return self.wallet.persist();
        }
        if !self.non_interactive {
            return self.wallet.save(true);
        }
        let env = BasicIdentity::PARAMS.env_password;
        if std::env::var(env).is_err() {
            bail!("{env} is not set; refusing to prompt for a new wallet password");
        }
        // Leaves no entry for the new wallet in the OS keychain.
        self.wallet.save_with_provider(true, &MemoryProvider::new())
    }

    /// Add an identity under an unused name. The first becomes active.
    fn add(&mut self, name: &str, identity: BasicIdentity) -> Result<()> {
        let data = &mut self.wallet.data;
        if data.identities.contains_key(name) {
            bail!("Identity '{name}' already exists");
        }
        data.identities.insert(name.to_string(), identity);
        data.active_identity.get_or_insert_with(|| name.to_string());
        self.save()
    }
}

/// A name that a signer reference can select without a prefix.
fn check_new_name(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with("file:") || name.starts_with("wallet:") {
        bail!("an identity name cannot be empty or start with file: or wallet:");
    }
    Ok(())
}

fn ed25519_identity(key: &ed25519_dalek::SigningKey) -> Result<BasicIdentity> {
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    Ok(BasicIdentity::new(
        created_at,
        key.verifying_key().to_bytes().to_vec(),
        key.to_bytes().to_vec(),
    ))
}

/// The public file of `mjolnir-blob-authority public`. As there, only an owner
/// key has a namespace.
fn public_json(signer: &SoftwareSigner, role: KeyRole) -> serde_json::Value {
    let key = signer.classical_public_key();
    let mut body = serde_json::json!({
        "format": "mjolnir-blob-public-key/v1",
        "role": match role {
            KeyRole::Owner => "owner",
            KeyRole::Ci => "ci",
        },
        "public_key": bs58::encode(&key.bytes).into_string(),
    });
    if role == KeyRole::Owner {
        let namespace = bs58::encode(key.fingerprint().as_bytes()).into_string();
        body["namespace"] = namespace.into();
    }
    body
}

fn identity_command(
    cmd: IdentityCommand,
    wallet_path: Option<&str>,
    non_interactive: bool,
) -> Result<()> {
    let load = || OpenWallet::load(wallet_path, non_interactive);
    match cmd {
        IdentityCommand::New {
            file: Some(path), ..
        } => {
            let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
            signing::write_seed_file(&path, key.as_bytes())?;
            // Read it back, so the key shown is the one that was stored.
            let seed = signing::load_seed_file(&path)?;
            let public = public_json(&SoftwareSigner::from_ed25519_seed(*seed), KeyRole::Owner);
            println!("Created key file {}", path.display());
            println!(
                "Public key: {}",
                public["public_key"].as_str().unwrap_or("")
            );
            println!("Namespace:  {}", public["namespace"].as_str().unwrap_or(""));
            Ok(())
        }
        IdentityCommand::New {
            name,
            name_option,
            file: None,
            no_pq,
        } => {
            let name = name
                .or(name_option)
                .unwrap_or_else(|| "default".to_string());
            check_new_name(&name)?;
            let mut open = load()?;
            if open.wallet.data.identities.contains_key(&name) {
                bail!("Identity '{name}' already exists");
            }

            let sk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
            let mut identity = ed25519_identity(&sk)?;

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
            open.add(&name, identity)?;
            println!("Created identity '{name}'");
            println!("Fingerprint: {fingerprint}");
            Ok(())
        }
        IdentityCommand::Import { name, file } => {
            check_new_name(&name)?;
            let seed = signing::load_seed_file(&file)?;
            let identity = ed25519_identity(&ed25519_dalek::SigningKey::from_bytes(&seed))?;
            let fingerprint = identity.fingerprint_b58();
            load()?.add(&name, identity)?;
            println!("Imported identity '{name}'");
            println!("Fingerprint: {fingerprint}");
            Ok(())
        }
        IdentityCommand::Public {
            reference,
            output,
            role,
        } => {
            let signer = signing::resolve(&reference, wallet_path.map(Path::new), non_interactive)?;
            let body = format!("{}\n", public_json(&signer, role));
            if let Some(path) = output {
                signing::write_public_file(&path, body.as_bytes())?;
            }
            print!("{body}");
            Ok(())
        }
        IdentityCommand::List => {
            let wallet = load()?.wallet;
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
            let wallet = load()?.wallet;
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
        IdentityCommand::Export { name, secret, file } => {
            if !secret {
                bail!(
                    "export writes secret keys; pass --secret to confirm, \
                     or use `ikey id public` for the public key"
                );
            }
            let wallet = load()?.wallet;
            let name = match name.or_else(|| wallet.data.active_identity.clone()) {
                Some(n) => n,
                None => bail!("No identity specified and no active identity set"),
            };
            let id = wallet
                .data
                .identities
                .get(&name)
                .ok_or_else(|| anyhow!("Identity '{name}' not found"))?;
            if let Some(path) = file {
                signing::write_seed_file(&path, &*signing::identity_seed(id)?)?;
                eprintln!(
                    "{} holds the secret Ed25519 key of '{name}'",
                    path.display()
                );
                return Ok(());
            }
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
            let mut open = load()?;
            let wallet = &mut open.wallet;
            if !wallet.data.identities.contains_key(&name) {
                bail!("Identity '{name}' not found");
            }
            wallet.data.active_identity = Some(name.clone());
            open.save()?;
            println!("Active identity: {name}");
            Ok(())
        }
        IdentityCommand::Delete { name } => {
            let mut open = load()?;
            let wallet = &mut open.wallet;
            if wallet.data.identities.remove(&name).is_none() {
                bail!("Identity '{name}' not found");
            }
            if wallet.data.active_identity.as_deref() == Some(&name) {
                wallet.data.active_identity = None;
            }
            open.save()?;
            println!("Deleted identity '{name}'");
            Ok(())
        }
    }
}

/// The publication owner tool. Installed beside this program or not at all.
const AUTHORITY_TOOL: &str = "mjolnir-blob-authority";

fn authority_command(args: &[OsString], wallet_path: Option<&str>) -> Result<()> {
    let tool = authority_tool()?;
    let mut command = std::process::Command::new(&tool);
    command.args(args);
    if let Some(path) = wallet_path {
        command.env(signing::WALLET_PATH_ENV, path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        Err(anyhow!("could not run {}: {error}", tool.display()))
    }
    #[cfg(not(unix))]
    {
        let status = command
            .status()
            .map_err(|error| anyhow!("could not run {}: {error}", tool.display()))?;
        std::process::exit(status.code().unwrap_or(1))
    }
}

/// Find the tool in the real directory of this executable. A symlink to `ikey`
/// elsewhere does not move the search.
fn authority_tool() -> Result<PathBuf> {
    let own = std::env::current_exe()?.canonicalize()?;
    let dir = own
        .parent()
        .ok_or_else(|| anyhow!("this program has no directory"))?;
    let tool = dir.join(format!("{AUTHORITY_TOOL}{}", std::env::consts::EXE_SUFFIX));
    let meta = std::fs::symlink_metadata(&tool).map_err(|_| {
        anyhow!(
            "{AUTHORITY_TOOL} is not installed in {}; PATH is not searched",
            dir.display()
        )
    })?;
    if !meta.is_file() {
        bail!("{} must be a regular file", tool.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&own)?.uid();
        if meta.mode() & 0o022 != 0 || (meta.uid() != owner && meta.uid() != 0) {
            bail!(
                "{} must have the owner of this program and no group or world write",
                tool.display()
            );
        }
    }
    Ok(tool)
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
