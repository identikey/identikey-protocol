//! `ikey cap` against a disposable wallet, issuer key and token files.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use identikey_capability::{
    append_holder_check, authorize, decode_bearer, holder_fingerprint, keypair_from_private_hex,
    mint_right, parse,
};
use identikey_wallet::{BasicIdentity, Wallet};
use tempfile::TempDir;

// Tokens the CLI cannot make itself, signed by the throwaway key [0x11; 32]
// over `right("example", "read")`.
/// An appended block claims `right("example", "admin")`.
const EXTRA_RIGHT: &str = "biscuit:EoQBChoKB2V4YW1wbGUYAyINCgsIBBIDGIAIEgIYABIkCAASIM3wYx0w27ZbjVMAGB1USYvPCYzAgz39Y83Ea2R1wHUcGkAsxm+VUhq07R7kyaQoy1E+K3vFDEYip+xQ+vFBCEEo9VuMNf2Nsjoh0iPz2bwOUJvMqnvGjzUIQOPPW7XPhGMOGnsKERgDIg0KCwgEEgMYgAgSAhgNEiQIABIgBTE2A389tKzT9Hwzpnqu9P/HuNii4oSE12qVR4JrlpUaQLHeKvIDMGlS6mI/JfSyKJ1DKN4NMRfAh728X0k4ctId2kchmddivpFrF0c+SDoSHONTMr7DACYokL6rFeqY5Q8iIgogoS48FgkFTk7gwGafE1Hu0afJ+RfFrjYD4LQMUTrlEKs=";
/// An appended block holds `check if time($t), $t < 2030-01-01T00:00:00Z`.
const TIME_CHECK: &str = "biscuit:EoQBChoKB2V4YW1wbGUYAyINCgsIBBIDGIAIEgIYABIkCAASIM3wYx0w27ZbjVMAGB1USYvPCYzAgz39Y83Ea2R1wHUcGkAsxm+VUhq07R7kyaQoy1E+K3vFDEYip+xQ+vFBCEEo9VuMNf2Nsjoh0iPz2bwOUJvMqnvGjzUIQOPPW7XPhGMOGpkBCi8KAXQYAzIoCiYKAggbEgcIBRIDCIEIGhcKBQoDCIEICggKBiCAse+GBwoEGgIIABIkCAASIInyNfwL2Dty9n04vkUkrFn3X+MZ/c9hMZZFcPHNVxK9GkCcBOg3v4pD4vGxOYBkwGVpx2QYfFTloDEreSylEh37LTR+2p59YljzoQvfaQs6q2QjvDT3x9mEzHAHeNCdR5UNIiIKIGaSASLbxVL02FSEzhR2YiqC0g2jmyLXQoOO4nAd69H6";
/// An appended holder check for 64 zeros also says `or true`.
const LOOSE_HOLDER: &str = "biscuit:EoQBChoKB2V4YW1wbGUYAyINCgsIBBIDGIAIEgIYABIkCAASIM3wYx0w27ZbjVMAGB1USYvPCYzAgz39Y83Ea2R1wHUcGkAsxm+VUhq07R7kyaQoy1E+K3vFDEYip+xQ+vFBCEEo9VuMNf2Nsjoh0iPz2bwOUJvMqnvGjzUIQOPPW7XPhGMOGvMBCoYBCgZob2xkZXIKAmZwCkAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwGAYyNAokCgIIGxIICIEIEgMIgggaFAoFCgMIgggKBQoDGIMICgQaAggVCgwKAggbGgYKBAoCMAESJAgAEiB5vuKWQw4cwGRxOm5FhxqlsY6iptYuhbjUxCasg9/tHRpA0+qpzEMEykqVJU5oRpLVE24If6CTeTuvkGoSdkjL3gCg5g67pn1lWy3L2Le1HT2HBpRojcL5sBSMaGB64wONBigBIiIKIEAcZXlAiRL6HasjV0O4ofNSoSU0qu+7Ow3/NSb9p0K4";
/// Authority fact `blob_profile("mjolnir/blob-use/v1")`.
const BLOB_USE: &str = "biscuit:EpsBCjEKDGJsb2JfcHJvZmlsZQoTbWpvbG5pci9ibG9iLXVzZS92MRgDIgoKCAiACBIDGIEIEiQIABIg9kh9JnJmtxUzQyQNDxEAAn3dv8ycNX9NHEpWdnQBJ/QaQDjLwHiptndvsp8boUgXA2FGeNFwj3iG2peLjaEMyYl9H/8ZK9Myb9WOkVBKgjYwiQcritFx36jNAY1VMJyccwUiIgog35teXvEJutTyNH7aXcRLMOxS8oiIQTmyZ3P862YVQbk=";

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    /// Issuer key `[0x11; 32]`. A wallet is created only on first use.
    fn new() -> Self {
        let this = Self {
            dir: TempDir::new().unwrap(),
        };
        this.private("issuer.key", format!("{}\n", "11".repeat(32)).as_bytes());
        this
    }

    fn with_identities(names: &[&str]) -> Self {
        let this = Self::new();
        for name in names {
            ok(&this.run(&["identity", "new", "--no-pq", "--name", name]));
        }
        this
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn private(&self, name: &str, bytes: &[u8]) {
        fs::write(self.path(name), bytes).unwrap();
        fs::set_permissions(self.path(name), fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ikey"))
            .args(args)
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("IDENTIKEY_WALLET", self.path("wallet.ikeyw"))
            .env("IDENTIKEY_WALLET_PASSWORD", "test-password")
            .env("IDENTIKEY_NO_KEYCHAIN", "1")
            .env_remove("IDENTIKEY_WALLET_KEY")
            .stdin(Stdio::null())
            .output()
            .expect("run ikey")
    }

    /// `ikey cap <verb> --token <token> --issuer-public-key <issuer> …`
    fn on_token(&self, verb: &str, token: &str, rest: &[&str]) -> Output {
        let issuer = issuer_public();
        let mut args = vec!["cap", verb, "--token", token];
        args.extend(["--issuer-public-key", &issuer]);
        args.extend(rest);
        self.run(&args)
    }

    fn issue(&self, holder: &[&str], out: &str) -> Output {
        let mut args = vec!["cap", "issue", "--issuer-key-file", "issuer.key"];
        args.extend(["--resource", "vm-1", "--operation", "read", "--out", out]);
        args.extend(holder);
        self.run(&args)
    }

    fn public_key(&self, name: &str) -> Vec<u8> {
        let wallet: Wallet<BasicIdentity> =
            Wallet::open(self.path("wallet.ikeyw"), "test-password").unwrap();
        wallet.data.identities[name].ed25519.public.clone()
    }

    fn token(&self, name: &str) -> Vec<u8> {
        decode_bearer(&fs::read_to_string(self.path(name)).unwrap()).unwrap()
    }
}

fn issuer() -> identikey_capability::KeyPair {
    keypair_from_private_hex(&"11".repeat(32)).unwrap()
}

fn issuer_public() -> String {
    hex::encode(issuer().public().to_bytes())
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ok(output: &Output) -> String {
    assert!(output.status.success(), "{}", text(output));
    text(output)
}

fn denied(output: &Output, why: &str) {
    assert!(!output.status.success(), "{}", text(output));
    assert!(text(output).contains(why), "want {why:?}: {}", text(output));
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

const READ: [&str; 4] = ["--resource", "vm-1", "--operation", "read"];

#[test]
fn issue_show_verify_and_attenuate_for_one_holder() {
    let fx = Fixture::with_identities(&["alice", "bob"]);
    let atom = hex::encode(holder_fingerprint(&fx.public_key("alice")).unwrap());

    let issued = ok(&fx.issue(&["--holder", "alice"], "root.cap"));
    assert!(issued.contains(&issuer_public()));
    assert!(issued.contains(&atom));
    assert_eq!(mode(&fx.path("root.cap")), 0o600);

    let shown = ok(&fx.on_token("show", "root.cap", &[]));
    assert!(shown.contains("\"vm-1\"") && shown.contains("\"read\""));
    assert!(shown.contains(&atom));
    assert!(shown.contains("Live state: not checked"));

    let verify =
        |token: &str, holder: &[&str]| fx.on_token("verify", token, &[&READ[..], holder].concat());
    ok(&verify("root.cap", &["--holder", "alice"]));
    denied(
        &verify("root.cap", &["--holder", "bob"]),
        "not bound to this holder",
    );
    denied(&verify("root.cap", &[]), "--holder");
    denied(
        &fx.on_token(
            "verify",
            "root.cap",
            &[
                "--resource",
                "vm-1",
                "--operation",
                "write",
                "--holder",
                "alice",
            ],
        ),
        "does not grant",
    );

    let before = fs::read(fx.path("root.cap")).unwrap();
    let out = fx.on_token(
        "attenuate",
        "root.cap",
        &["--holder", "alice", "--out", "child.cap"],
    );
    ok(&out);
    assert_eq!(fs::read(fx.path("root.cap")).unwrap(), before);
    assert_eq!(mode(&fx.path("child.cap")), 0o600);
    ok(&verify("child.cap", &["--holder", "alice"]));

    // The library agrees, and the child gained nothing.
    let public = issuer().public();
    let (root, child) = (fx.token("root.cap"), fx.token("child.cap"));
    assert_eq!(
        parse(&child, public).unwrap().block_count(),
        parse(&root, public).unwrap().block_count() + 1
    );
    authorize(&child, public, Some(&atom), "vm-1", "read").unwrap();
    assert!(authorize(&child, public, None, "vm-1", "read").is_err());
    assert!(authorize(&child, public, Some(&atom), "vm-1", "write").is_err());

    // No command echoed a credential.
    let wire = fs::read_to_string(fx.path("child.cap")).unwrap();
    for output in [&issued, &shown, &text(&out)] {
        assert!(!output.contains("biscuit:") && !output.contains(&"11".repeat(32)));
        assert!(!output.contains(wire.trim()));
    }
}

#[test]
fn attenuation_refuses_another_holder() {
    let fx = Fixture::with_identities(&["alice", "bob"]);
    ok(&fx.issue(&["--holder", "alice"], "root.cap"));
    let run = |holder: &str| {
        fx.on_token(
            "attenuate",
            "root.cap",
            &["--holder", holder, "--out", "child.cap"],
        )
    };
    denied(&run("bob"), "not bound to this holder");
    // A missing identity never falls back to the active one (alice).
    assert!(!run("carol").status.success());
    assert!(!fx.path("child.cap").exists());
}

#[test]
fn an_unbound_token_can_be_bound_to_a_local_holder() {
    let fx = Fixture::with_identities(&["alice", "bob"]);
    // Raw Biscuit bytes are accepted as well as the biscuit: form.
    fx.private("open.cap", &mint_right(&issuer(), "vm-1", "read").unwrap());
    assert!(ok(&fx.on_token("show", "open.cap", &[])).contains("Holder:     none"));
    ok(&fx.on_token("verify", "open.cap", &READ));

    ok(&fx.on_token(
        "attenuate",
        "open.cap",
        &["--holder", "alice", "--out", "bound.cap"],
    ));
    let verify = |holder| {
        fx.on_token(
            "verify",
            "bound.cap",
            &[&READ[..], &["--holder", holder]].concat(),
        )
    };
    ok(&verify("alice"));
    denied(&verify("bob"), "not bound to this holder");
}

#[test]
fn conflicting_holder_checks_are_reported() {
    let fx = Fixture::new();
    let root = issuer();
    let mut token = mint_right(&root, "vm-1", "read").unwrap();
    for atom in ["aa".repeat(32), "bb".repeat(32)] {
        token = append_holder_check(&parse(&token, root.public()).unwrap(), &atom).unwrap();
    }
    fx.private("two.cap", &token);
    assert!(ok(&fx.on_token("show", "two.cap", &[])).contains("no holder can use this token"));
}

#[test]
fn issue_to_a_public_key_needs_no_wallet() {
    let fx = Fixture::new();
    let public = "22".repeat(32);
    // Not every 32 bytes are a curve point, so derive one.
    let holder = keypair_from_private_hex(&public)
        .unwrap()
        .public()
        .to_bytes();
    let out = ok(&fx.issue(&["--holder-public-key", &hex::encode(&holder)], "root.cap"));
    assert!(out.contains(&hex::encode(holder_fingerprint(&holder).unwrap())));
    // The base58 form that `ikey identity public` prints names the same key.
    let base58 = bs58::encode(&holder).into_string();
    let again = ok(&fx.issue(&["--holder-public-key", &base58], "again.cap"));
    assert!(again.contains(&hex::encode(holder_fingerprint(&holder).unwrap())));
    assert!(!fx.path("wallet.ikeyw").exists());

    denied(&fx.issue(&[], "x.cap"), "--holder");
    denied(
        &fx.issue(&["--holder-public-key", "zz"], "x.cap"),
        "not valid",
    );
    assert!(!fx.path("x.cap").exists());
}

#[test]
fn an_ikey_key_file_can_be_the_issuer_or_the_holder() {
    let fx = Fixture::new();
    let seed = format!("ed25519-seed:{}\n", "11".repeat(32));
    fx.private("issuer.key", seed.as_bytes());
    fx.private(
        "holder.key",
        format!("ed25519-seed:{}\n", "22".repeat(32)).as_bytes(),
    );
    let holder = ["--holder", "file:holder.key"];
    ok(&fx.issue(&holder, "root.cap"));
    ok(&fx.on_token("verify", "root.cap", &[&READ[..], &holder].concat()));
    denied(
        &fx.on_token(
            "verify",
            "root.cap",
            &[&READ[..], &["--holder", "file:issuer.key"]].concat(),
        ),
        "not bound to this holder",
    );
    assert!(!fx.path("wallet.ikeyw").exists());
}

#[test]
fn private_files_are_enforced_and_never_replaced() {
    let fx = Fixture::new();
    let holder = issuer_public();
    let holder = ["--holder-public-key", holder.as_str()];

    fx.private("taken.cap", b"keep");
    assert!(!fx.issue(&holder, "taken.cap").status.success());
    assert_eq!(fs::read(fx.path("taken.cap")).unwrap(), b"keep");

    symlink(fx.path("elsewhere"), fx.path("link.cap")).unwrap();
    assert!(!fx.issue(&holder, "link.cap").status.success());
    assert!(!fx.path("elsewhere").exists());

    ok(&fx.issue(&holder, "root.cap"));
    symlink(fx.path("root.cap"), fx.path("alias.cap")).unwrap();
    denied(&fx.on_token("show", "alias.cap", &[]), "not a regular file");
    fs::hard_link(fx.path("root.cap"), fx.path("hard.cap")).unwrap();
    denied(&fx.on_token("show", "root.cap", &[]), "more than one link");
    fs::remove_file(fx.path("hard.cap")).unwrap();
    fs::set_permissions(fx.path("root.cap"), fs::Permissions::from_mode(0o640)).unwrap();
    denied(&fx.on_token("show", "root.cap", &[]), "chmod 600");
    denied(&fx.on_token("show", ".", &[]), "not a regular file");

    fs::set_permissions(fx.path("issuer.key"), fs::Permissions::from_mode(0o644)).unwrap();
    denied(&fx.issue(&holder, "x.cap"), "chmod 600");

    let bad = format!("{}zz", "ab".repeat(31));
    fx.private("issuer.key", bad.as_bytes());
    let refused = fx.issue(&holder, "x.cap");
    denied(&refused, "64 lowercase hex");
    assert!(!text(&refused).contains("abab") && !text(&refused).contains('z'));

    fx.private("big.cap", &vec![0; 64 * 1024 + 1]);
    denied(&fx.on_token("show", "big.cap", &[]), "too large");
}

#[test]
fn unsupported_and_untrusted_tokens_are_refused() {
    let fx = Fixture::new();
    let root = issuer();
    for (name, token, why) in [
        ("extra", EXTRA_RIGHT, "exactly one authority right"),
        ("time", TIME_CHECK, "canonical holder check"),
        ("loose", LOOSE_HOLDER, "canonical holder check"),
        ("blob", BLOB_USE, "not adopted"),
        ("junk", "biscuit:!!", "not a valid biscuit"),
    ] {
        fx.private(name, token.as_bytes());
        denied(&fx.on_token("show", name, &[]), why);
        denied(&fx.on_token("verify", name, &READ), why);
    }

    let login = mint_right(&root, "mjolnir-login-profile/v1:00", "login_mode:holder").unwrap();
    fx.private("login", &login);
    denied(&fx.on_token("show", "login", &[]), "login tokens");
    fx.private("packed", b"MJLP1....");
    denied(&fx.on_token("show", "packed", &[]), "login tokens");

    let mut token = mint_right(&root, "vm-1", "read").unwrap();
    fx.private("good", &token);
    let stranger = hex::encode(
        keypair_from_private_hex(&"33".repeat(32))
            .unwrap()
            .public()
            .to_bytes(),
    );
    denied(
        &fx.run(&[
            "cap",
            "show",
            "--token",
            "good",
            "--issuer-public-key",
            &stranger,
        ]),
        "not valid for this issuer",
    );
    let middle = token.len() / 2;
    token[middle] ^= 0xff;
    fx.private("tampered", &token);
    denied(
        &fx.on_token("show", "tampered", &[]),
        "not valid for this issuer",
    );
}

#[test]
fn reserved_and_malformed_rights_are_not_issued() {
    let fx = Fixture::new();
    let public = issuer_public();
    for (resource, operation, why) in [
        ("mjolnir-login-profile/v1:00", "read", "login tokens"),
        ("vm-1", "login_mode:holder", "login tokens"),
        ("", "read", "resource must be"),
        ("vm-1", "read\nx", "operation must be"),
    ] {
        let out = fx.run(&[
            "cap",
            "issue",
            "--issuer-key-file",
            "issuer.key",
            "--holder-public-key",
            &public,
            "--resource",
            resource,
            "--operation",
            operation,
            "--out",
            "x.cap",
        ]);
        denied(&out, why);
        assert!(!fx.path("x.cap").exists());
    }
}

#[test]
fn delegation_and_revocation_are_denied() {
    let fx = Fixture::new();
    denied(&fx.run(&["cap", "delegate"]), "not available offline");
    denied(
        &fx.run(&["cap", "delegate", "--token", "root.cap", "--to", "bob"]),
        "not available offline",
    );
    denied(
        &fx.run(&["cap", "revoke", "--token", "root.cap"]),
        "Nothing was revoked",
    );
}
