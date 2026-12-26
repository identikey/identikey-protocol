//! `ikey cap` — offline work with IdentiKey capability tokens.
//!
//! Covers one closed profile: a single authority `right(resource, operation)`
//! plus canonical holder checks, which is what `identikey-capability` mints
//! and authorizes. Anything else is refused rather than half-described.
//! Nothing here opens a socket or claims that a live service will accept a
//! token. See `ikey/CAP.md`.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Subcommand};
use identikey_auth::{ClassicalAlg, Signer as _};
use identikey_capability::{
    Biscuit, KeyPair, PublicKey, append_holder_check, authorize, decode_bearer, encode_bearer,
    holder_fingerprint, keypair_from_private_hex, mint_right, new_keypair, parse, public_from_hex,
};

/// Largest token or key file read.
const MAX_FILE: u64 = 64 * 1024;
/// Prefix of Mjolnir's packed login token, which wraps a Biscuit.
const LOGIN_MAGIC: &[u8] = b"MJLP1";

#[derive(Subcommand)]
pub enum CapCommand {
    /// Check a token's signature chain and print what it grants
    Show {
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Check offline that a token permits one operation for a local holder
    Verify {
        #[command(flatten)]
        token: TokenArgs,
        /// Resource the token must name
        #[arg(long)]
        resource: String,
        /// Operation the token must permit
        #[arg(long)]
        operation: String,
        /// Local identity (wallet name or file reference) acting as the holder
        #[arg(long)]
        holder: Option<String>,
    },
    /// Mint a holder-bound root token with an issuer service key
    Issue {
        /// Private file with the issuer's Ed25519 key: 64 lowercase hex
        /// characters, with or without the `ed25519-seed:` prefix
        #[arg(long)]
        issuer_key_file: PathBuf,
        /// Resource to grant
        #[arg(long)]
        resource: String,
        /// Operation to grant
        #[arg(long)]
        operation: String,
        #[command(flatten)]
        recipient: RecipientArgs,
        /// New private file for the token. An existing file is never replaced
        #[arg(long)]
        out: PathBuf,
    },
    /// Append a holder check for the same local holder. Rights cannot grow
    Attenuate {
        #[command(flatten)]
        token: TokenArgs,
        /// Local identity (wallet name or file reference) that holds the token
        #[arg(long)]
        holder: String,
        /// New private file for the token. An existing file is never replaced
        #[arg(long)]
        out: PathBuf,
    },
    /// Not available: handing a token to another key needs its issuer
    Delegate {
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Not available: revocation is live state kept by the service
    Revoke {
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Args)]
pub struct TokenArgs {
    /// Private file holding the token, raw or as `biscuit:<base64>`
    #[arg(long)]
    token: PathBuf,
    /// Trusted issuer Ed25519 public key, in hex or base58
    #[arg(long)]
    issuer_public_key: String,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct RecipientArgs {
    /// Local identity (wallet name or file reference) that will hold the token
    #[arg(long)]
    holder: Option<String>,
    /// Ed25519 public key that will hold the token, in hex or base58. This is
    /// `public_key` from `ikey identity public`, not `namespace`
    #[arg(long)]
    holder_public_key: Option<String>,
}

pub fn run(command: CapCommand, wallet_path: Option<&Path>, non_interactive: bool) -> Result<()> {
    let local_holder = |reference: &str| holder_atom(reference, wallet_path, non_interactive);
    match command {
        CapCommand::Show { token } => {
            let (_, _, grant) = token.open()?;
            println!("Signature:  valid for the supplied issuer key");
            grant.print();
            print_offline_note();
        }
        CapCommand::Verify {
            token,
            resource,
            operation,
            holder,
        } => {
            let (bytes, issuer, grant) = token.open()?;
            if grant.resource != resource || grant.operation != operation {
                bail!("denied: the token does not grant {operation:?} on {resource:?}");
            }
            let holder = holder.as_deref().map(local_holder).transpose()?;
            match (&holder, grant.holders.is_empty()) {
                (None, false) => {
                    bail!("denied: the token is bound to a holder; name it with --holder")
                }
                (Some(atom), false) => grant.require_holder(atom)?,
                (_, true) => {}
            }
            authorize(&bytes, issuer, holder.as_deref(), &resource, &operation)
                .map_err(|e| anyhow!("denied: {e}"))?;
            println!("Offline checks passed.");
            grant.print();
            print_offline_note();
        }
        CapCommand::Issue {
            issuer_key_file,
            resource,
            operation,
            recipient,
            out,
        } => {
            check_name("resource", &resource)?;
            check_name("operation", &operation)?;
            refuse_reserved(&resource, &operation)?;
            let atom = match (&recipient.holder, &recipient.holder_public_key) {
                (Some(reference), None) => local_holder(reference)?,
                (None, Some(public)) => {
                    let public = public_key(public).context("--holder-public-key is not valid")?;
                    hex::encode(holder_fingerprint(&public.to_bytes())?)
                }
                _ => bail!("name exactly one holder"),
            };
            let issuer = read_issuer_key(&issuer_key_file)?;
            let public = issuer.public();
            let root = mint_right(&issuer, &resource, &operation)?;
            let token = append_holder_check(&parse(&root, public)?, &atom)?;

            let grant = Grant::read(&parse(&token, public)?)?;
            ensure!(
                grant.resource == resource && grant.operation == operation,
                "the minted token does not match the request"
            );
            grant.require_holder(&atom)?;
            authorize(&token, public, Some(&atom), &resource, &operation)?;

            write_new_private(&out, &token)?;
            println!("Issued a holder-bound token to {}", out.display());
            println!("Issuer key: {}", hex::encode(public.to_bytes()));
            grant.print();
        }
        CapCommand::Attenuate { token, holder, out } => {
            let (bytes, issuer, before) = token.open()?;
            let atom = local_holder(&holder)?;
            if !before.holders.is_empty() {
                before.require_holder(&atom)?;
            }
            let next = append_holder_check(&parse(&bytes, issuer)?, &atom)?;

            let after = Grant::read(&parse(&next, issuer)?)?;
            ensure!(
                after.resource == before.resource
                    && after.operation == before.operation
                    && after.blocks == before.blocks + 1,
                "the attenuated token does not match its parent"
            );
            after.require_holder(&atom)?;
            authorize(
                &next,
                issuer,
                Some(&atom),
                &before.resource,
                &before.operation,
            )?;

            write_new_private(&out, &next)?;
            println!("Wrote the attenuated token to {}", out.display());
            println!("The original token is unchanged and still usable.");
            after.print();
        }
        CapCommand::Delegate { .. } => bail!(
            "cross-holder delegation is not available offline: a token cannot be rebound to \
             another key by attenuation. Ask the issuer to issue one for that holder"
        ),
        CapCommand::Revoke { .. } => bail!(
            "revocation is not available offline: it is live state kept by the service that \
             accepts the token. Nothing was revoked"
        ),
    }
    Ok(())
}

fn print_offline_note() {
    println!("Live state: not checked (revocation, epoch and service policy are unknown)");
}

impl TokenArgs {
    fn open(&self) -> Result<(Vec<u8>, PublicKey, Grant)> {
        let issuer =
            public_key(&self.issuer_public_key).context("--issuer-public-key is not valid")?;
        let bytes = read_token(&self.token)?;
        let token = parse(&bytes, issuer)
            .map_err(|e| anyhow!("the token is not valid for this issuer: {e}"))?;
        let grant = Grant::read(&token)?;
        Ok((bytes, issuer, grant))
    }
}

/// Everything a supported token says.
struct Grant {
    resource: String,
    operation: String,
    /// Distinct holder atoms. Every one must match, so two can never pass.
    holders: BTreeSet<String>,
    blocks: usize,
}

impl Grant {
    fn read(token: &Biscuit) -> Result<Self> {
        if token.external_public_keys().iter().any(Option::is_some) {
            bail!("unsupported token: it carries a third-party block");
        }
        if token.context().iter().any(Option::is_some) {
            bail!("unsupported token: it carries a block context");
        }
        let mut world = token.authorizer().context("read token")?;
        let (facts, rules, checks, _) = world.dump();
        if facts.iter().any(|f| f.predicate.name.starts_with("blob_")) {
            bail!("unsupported profile: mjolnir/blob-use/v1 is not adopted");
        }
        // `query` sees only the authority block; `facts` covers every block.
        // One of each means no later block claims anything of its own.
        let rights: Vec<(String, String)> =
            if facts.len() == 1 && rules.is_empty() && facts[0].predicate.name == "right" {
                world
                    .query("data($r, $o) <- right($r, $o)")
                    .context("unsupported profile: right is not a pair of strings")?
            } else {
                Vec::new()
            };
        let Ok([(resource, operation)]) = <[_; 1]>::try_from(rights) else {
            bail!("unsupported profile: expected exactly one authority right(resource, operation)");
        };
        refuse_reserved(&resource, &operation)?;

        let mut holders = BTreeSet::new();
        for check in &checks {
            let source = check.to_string();
            let atom = source
                .split('"')
                .nth(1)
                .filter(|atom| is_atom(atom))
                .ok_or_else(unsupported_check)?;
            // The library's own check is the reference, compared as parsed
            // structure. The text only supplies a candidate fingerprint.
            let scratch = new_keypair();
            let minted = mint_right(&scratch, "r", "o")?;
            let bound = append_holder_check(&parse(&minted, scratch.public())?, atom)?;
            let (_, _, canonical, _) = parse(&bound, scratch.public())?.authorizer()?.dump();
            if !canonical.contains(check) {
                return Err(unsupported_check());
            }
            holders.insert(atom.to_string());
        }
        Ok(Self {
            resource,
            operation,
            holders,
            blocks: token.block_count(),
        })
    }

    fn require_holder(&self, atom: &str) -> Result<()> {
        if self.holders.len() == 1 && self.holders.contains(atom) {
            return Ok(());
        }
        bail!("denied: the token is not bound to this holder alone")
    }

    /// Debug formatting escapes control characters that a token may carry.
    fn print(&self) {
        println!("Resource:   {:?}", self.resource);
        println!("Operation:  {:?}", self.operation);
        if self.holders.is_empty() {
            println!("Holder:     none (anyone with the token bytes can use it)");
        }
        for atom in &self.holders {
            println!("Holder:     {atom}");
        }
        if self.holders.len() > 1 {
            println!("            conflicting holder checks: no holder can use this token");
        }
        println!("Blocks:     {}", self.blocks);
    }
}

fn unsupported_check() -> anyhow::Error {
    anyhow!("unsupported token: it carries a check other than the canonical holder check")
}

/// Profiles that own their issuance, even though they reuse `right/2`.
fn refuse_reserved(resource: &str, operation: &str) -> Result<()> {
    if resource.starts_with("mjolnir-login-profile/") || operation.starts_with("login_mode:") {
        bail!("unsupported profile: Mjolnir issues and checks its own login tokens");
    }
    Ok(())
}

fn check_name(what: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.chars().any(char::is_control) {
        bail!("{what} must be non-empty and contain no control characters");
    }
    Ok(())
}

/// Hex, or the base58 form that `ikey identity public` prints. 32 bytes of
/// base58 never reach 64 characters, so the two cannot be confused.
fn public_key(text: &str) -> Result<PublicKey> {
    let text = text.trim();
    if text.len() == 64 {
        return Ok(public_from_hex(text)?);
    }
    let bytes = bs58::decode(text)
        .into_vec()
        .map_err(|_| anyhow!("expected 32 bytes as hex or base58"))?;
    Ok(public_from_hex(&hex::encode(bytes))?)
}

/// 32 bytes as lowercase hex, the form a holder check uses.
fn is_atom(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Holder atom of a key this process controls. It is the auth-challenge v1 §5
/// fingerprint, which differs from the one `ikey identity show` prints.
fn holder_atom(
    reference: &str,
    wallet_path: Option<&Path>,
    non_interactive: bool,
) -> Result<String> {
    let key = identikey_wallet::signing::resolve(reference, wallet_path, non_interactive)?
        .classical_public_key();
    if key.alg != ClassicalAlg::Ed25519 {
        bail!("a capability holder must be an Ed25519 identity");
    }
    Ok(hex::encode(holder_fingerprint(&key.bytes)?))
}

fn read_token(path: &Path) -> Result<Vec<u8>> {
    let raw = read_private(path)?;
    let text = raw.trim_ascii_start();
    let bytes = if text.starts_with(b"biscuit:") || text.starts_with(b"Bearer ") {
        std::str::from_utf8(&raw)
            .ok()
            .and_then(|text| decode_bearer(text).ok())
            .ok_or_else(|| anyhow!("{} is not a valid biscuit:<base64> token", path.display()))?
    } else {
        raw
    };
    if bytes.starts_with(LOGIN_MAGIC) {
        bail!("unsupported profile: Mjolnir issues and checks its own login tokens");
    }
    Ok(bytes)
}

fn read_issuer_key(path: &Path) -> Result<KeyPair> {
    let raw = read_private(path)?;
    // Bare hex is Mjolnir's authority file; the prefix is an `ikey` key file.
    let digits = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let digits = digits.strip_prefix(b"ed25519-seed:").unwrap_or(digits);
    // Never forward a parser error: it can quote a character of the key.
    std::str::from_utf8(digits)
        .ok()
        .filter(|text| is_atom(text))
        .and_then(|text| keypair_from_private_hex(text).ok())
        .ok_or_else(|| {
            anyhow!(
                "{} must contain an Ed25519 key as 64 lowercase hex characters",
                path.display()
            )
        })
}

fn read_private(path: &Path) -> Result<Vec<u8>> {
    let read = || format!("read {}", path.display());
    // Look first, because opening a FIFO blocks and opening a symlink follows
    // it. Then check what was really opened.
    let named = fs::symlink_metadata(path).with_context(read)?;
    check_private(path, &named)?;
    let file = File::open(path).with_context(read)?;
    let opened = file.metadata().with_context(read)?;
    check_private(path, &opened)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
            bail!("{} changed while it was opened", path.display());
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .with_context(read)?;
    if bytes.len() as u64 > MAX_FILE {
        bail!("{} is too large", path.display());
    }
    Ok(bytes)
}

fn check_private(path: &Path, meta: &Metadata) -> Result<()> {
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            bail!("{} has more than one link", path.display());
        }
        if meta.mode() & 0o077 != 0 {
            bail!(
                "{} is accessible to other users; run chmod 600 on it",
                path.display()
            );
        }
    }
    Ok(())
}

/// Write a token as `biscuit:<base64>`. Never follows or replaces a file.
fn write_new_private(path: &Path, token: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    let written = writeln!(file, "{}", encode_bearer(token)).and_then(|()| file.sync_all());
    if let Err(e) = written {
        let _ = fs::remove_file(path);
        return Err(e).with_context(|| format!("write {}", path.display()));
    }
    Ok(())
}
