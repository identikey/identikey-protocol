//! `ikey id` and `ikey authority`, run against disposable wallets and keys.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

struct Lab {
    dir: TempDir,
}

impl Lab {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The disposable setup from `ikey/IDENTITY.md`.
    fn command(&self, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(self.dir.path())
            .env("IDENTIKEY_WALLET", self.path("wallet.ikeyw"))
            .env("IDENTIKEY_WALLET_PASSWORD", "disposable")
            .env("IDENTIKEY_NO_KEYCHAIN", "1")
            .env_remove("IDENTIKEY_WALLET_KEY")
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(Path::new(env!("CARGO_BIN_EXE_ikey")), args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        String::from_utf8(output.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} succeeded");
        assert!(output.stdout.is_empty(), "{args:?} wrote to stdout");
        stderr(&output)
    }

    fn public(&self, reference: &str) -> Value {
        serde_json::from_str(&self.ok(&["id", "public", reference])).unwrap()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn positional_and_old_option_names_both_work() {
    let lab = Lab::new();
    lab.ok(&["id", "new", "alice", "--no-pq"]);
    lab.ok(&["identity", "new", "--name", "bob", "--no-pq"]);
    lab.ok(&["identity", "new", "--no-pq"]);
    let list = lab.ok(&["id", "list"]);
    for name in ["alice (active)", "bob", "default"] {
        assert!(list.contains(name), "{list}");
    }
    assert!(lab.fails(&["id", "new", "bob"]).contains("already exists"));
    lab.fails(&["id", "new", "a", "--name", "b"]);
    lab.fails(&["id", "new", "a", "--file", "a.key"]);
    lab.fails(&["id", "new", "file:a"]);
    lab.ok(&["id", "use", "bob"]);
    lab.ok(&["id", "delete", "alice"]);
    assert!(lab.ok(&["id", "list"]).contains("bob (active)"));
}

#[test]
fn key_file_needs_no_wallet_and_prints_no_secret() {
    let lab = Lab::new();
    let shown = lab.ok(&["id", "new", "--file", "ci.key"]);
    assert!(!lab.path("wallet.ikeyw").exists());
    let stored = fs::read_to_string(lab.path("ci.key")).unwrap();
    let seed = stored.trim_end().strip_prefix("ed25519-seed:").unwrap();
    assert_eq!(seed.len(), 64);
    assert!(!shown.contains(seed));

    let body = lab.public("file:ci.key");
    assert!(shown.contains(body["public_key"].as_str().unwrap()));
    assert!(shown.contains(body["namespace"].as_str().unwrap()));
    lab.fails(&["id", "new", "--file", "ci.key"]);
    assert_eq!(fs::read_to_string(lab.path("ci.key")).unwrap(), stored);
}

/// Values produced by `mjolnir-blob-authority public` for the seed 07 × 32.
#[test]
fn public_json_matches_the_authority_tool() {
    let lab = Lab::new();
    fs::write(lab.path("k"), [7u8; 32]).unwrap();
    fs::set_permissions(lab.path("k"), fs::Permissions::from_mode(0o600)).unwrap();
    let key = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";

    let owner = lab.public("file:k");
    assert_eq!(owner["format"], "mjolnir-blob-public-key/v1");
    assert_eq!(owner["role"], "owner");
    assert_eq!(owner["public_key"], key);
    assert_eq!(
        owner["namespace"],
        "637EYFJ38TUv9ugGQE91hXFcNcKHLvPujvW98wtM45qC"
    );

    let args = ["id", "public", "file:k", "--role", "ci", "-o", "ci.pub"];
    let shown = lab.ok(&args);
    assert_eq!(fs::read_to_string(lab.path("ci.pub")).unwrap(), shown);
    let ci: Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(
        ci,
        serde_json::json!({"format": "mjolnir-blob-public-key/v1", "role": "ci", "public_key": key})
    );
    // An existing output is never replaced.
    assert!(lab.fails(&args).contains("already exists"));
}

#[test]
fn a_missing_reference_does_not_use_the_active_identity() {
    let lab = Lab::new();
    lab.ok(&["id", "new", "active", "--no-pq"]);
    let missing = ["id", "public", "missing", "-o", "x.pub"];
    assert!(lab.fails(&missing).contains("not found"));
    assert!(!lab.path("x.pub").exists());
    lab.fails(&["id", "public"]);
}

#[test]
fn secret_export_is_opt_in_and_import_round_trips() {
    let lab = Lab::new();
    lab.ok(&["id", "new", "a", "--no-pq"]);
    assert!(lab.fails(&["id", "export", "a"]).contains("--secret"));
    lab.fails(&["id", "export", "a", "--file", "a.key"]);
    assert!(!lab.path("a.key").exists());

    let ur = lab.ok(&["id", "export", "a", "--secret"]);
    assert!(ur.to_ascii_lowercase().starts_with("ur:envelope/"));
    assert_eq!(
        lab.ok(&["id", "export", "a", "--secret", "--file", "a.key"]),
        ""
    );

    lab.ok(&["id", "import", "b", "--file", "a.key"]);
    assert_eq!(lab.public("a"), lab.public("b"));
    assert_eq!(lab.public("a"), lab.public("file:a.key"));
    lab.fails(&["id", "import", "a", "--file", "a.key"]);
}

#[test]
fn non_interactive_fails_without_a_password() {
    let lab = Lab::new();
    let ikey = Path::new(env!("CARGO_BIN_EXE_ikey"));
    let locked = |args: &[&str]| {
        let mut command = lab.command(ikey, args);
        let output = command
            .env_remove("IDENTIKEY_WALLET_PASSWORD")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(stderr(&output).contains("refusing to prompt"));
    };
    locked(&["id", "new", "a", "--no-pq", "--non-interactive"]);
    assert!(!lab.path("wallet.ikeyw").exists());
    lab.ok(&["id", "--non-interactive", "new", "a", "--no-pq"]);
    locked(&["id", "public", "a", "--non-interactive"]);
}

/// `ikey` copied into `bin/`, so a test controls what is beside it.
fn install(lab: &Lab) -> PathBuf {
    let bin = lab.path("bin");
    fs::create_dir(&bin).unwrap();
    let ikey = bin.join("ikey");
    fs::copy(env!("CARGO_BIN_EXE_ikey"), &ikey).unwrap();
    ikey
}

fn script(path: &Path, body: &str, mode: u32) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn authority_forwards_arguments_wallet_and_exit_status() {
    let lab = Lab::new();
    let ikey = install(&lab);
    script(
        &lab.path("bin/mjolnir-blob-authority"),
        r#"printf '%s\n' "$IDENTIKEY_WALLET" "$@"; exit 7"#,
        0o755,
    );
    let run = |args: &[&str]| {
        let output = lab.command(&ikey, args).output().unwrap();
        assert_eq!(output.status.code(), Some(7), "{}", stderr(&output));
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(
        run(&["--wallet", "w1", "auth", "first", "--out", "a b", "--help"]),
        "w1\nfirst\n--out\na b\n--help\n"
    );
    assert_eq!(
        run(&["authority", "--wallet", "w2", "inspect"]),
        "w2\ninspect\n"
    );
    let default = lab.path("wallet.ikeyw");
    assert_eq!(
        run(&["authority", "--help"]),
        format!("{}\n--help\n", default.display())
    );
}

#[test]
fn authority_is_found_only_beside_the_real_program() {
    let lab = Lab::new();
    let ikey = install(&lab);
    let decoy = lab.path("decoy");
    fs::create_dir(&decoy).unwrap();
    script(&decoy.join("mjolnir-blob-authority"), "echo decoy", 0o755);
    let link = decoy.join("ikey");
    std::os::unix::fs::symlink(&ikey, &link).unwrap();

    let refused = |program: &Path| {
        let mut command = lab.command(program, &["authority", "inspect"]);
        let output = command.env("PATH", &decoy).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        stderr(&output)
    };
    assert!(refused(&ikey).contains("not installed"));
    assert!(refused(&link).contains("not installed"));

    let sibling = lab.path("bin/mjolnir-blob-authority");
    script(&sibling, "echo writable", 0o775);
    assert!(refused(&ikey).contains("world write"));
    fs::remove_file(&sibling).unwrap();
    std::os::unix::fs::symlink(decoy.join("mjolnir-blob-authority"), &sibling).unwrap();
    assert!(refused(&ikey).contains("regular file"));
}
