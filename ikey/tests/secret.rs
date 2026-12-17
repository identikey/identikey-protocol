//! `ikey secret` round-trips a value through the wallet file and keeps it out of listings.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn run(dir: &TempDir, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ikey"));
    cmd.args(args)
        .env("IDENTIKEY_WALLET", dir.path().join("wallet.ikeyw"))
        .env("IDENTIKEY_WALLET_PASSWORD", "test-password")
        .env("IDENTIKEY_NO_KEYCHAIN", "1")
        .env_remove("IDENTIKEY_WALLET_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ikey");
    if let Some(bytes) = stdin {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait ikey")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn field<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap_or_else(|| panic!("missing {name} in {text}"))
        .trim()
}

#[test]
fn empty_and_oversized_values_do_not_create_a_wallet() {
    let dir = TempDir::new().unwrap();
    let empty = run(&dir, &["secret", "add", "--label", "github"], Some(b""));
    assert!(!empty.status.success(), "{}", stdout(&empty));
    assert!(!dir.path().join("wallet.ikeyw").exists());

    let mut big = vec![0u8; 64 * 1024 + 1];
    big[0] = b'x';
    let oversized = run(&dir, &["secret", "add", "--label", "github"], Some(&big));
    assert!(!oversized.status.success(), "{}", stdout(&oversized));
    assert!(!dir.path().join("wallet.ikeyw").exists());
}

#[test]
fn add_list_show_reveal_and_remove() {
    let dir = TempDir::new().unwrap();
    let value = b"ghp_disk_secret_value";
    let wallet_path = dir.path().join("wallet.ikeyw");

    let added = run(&dir, &["secret", "add", "--label", "github"], Some(value));
    assert!(
        added.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&added.stderr)
    );
    let added_text = stdout(&added);
    assert!(!added_text.contains("ghp_disk_secret_value"));
    let id = field(&added_text, "Id:").to_string();
    let commitment = field(&added_text, "Commitment:").to_string();
    assert_eq!(commitment.len(), 64);

    let on_disk = std::fs::read(&wallet_path).unwrap();
    assert!(
        !on_disk.windows(value.len()).any(|window| window == value),
        "secret bytes were written outside the wallet ciphertext"
    );

    let listed = run(&dir, &["secret", "list"], None);
    assert!(listed.status.success());
    let listed_text = stdout(&listed);
    assert!(listed_text.contains(&id));
    assert!(listed_text.contains("github"));
    assert!(listed_text.contains(&commitment));
    assert!(!listed_text.contains("ghp_disk_secret_value"));

    let shown = run(&dir, &["secret", "show", &id], None);
    assert!(shown.status.success(), "{}", stdout(&shown));
    let shown_text = stdout(&shown);
    assert!(shown_text.contains(&commitment));
    assert!(!shown_text.contains("ghp_disk_secret_value"));

    let revealed = run(&dir, &["secret", "show", "--reveal", &id], None);
    assert!(revealed.status.success());
    assert_eq!(revealed.stdout, value);

    let removed = run(&dir, &["secret", "remove", &id], None);
    assert!(removed.status.success(), "{}", stdout(&removed));
    let after = run(&dir, &["secret", "list"], None);
    assert!(after.status.success());
    assert_eq!(stdout(&after).trim(), "No secrets.");
}
