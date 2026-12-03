//! What the client keeps on disk: per group, the verifier's record (§14),
//! the bundle its tip came from (§14.1), and the URLs last used; per
//! operator, the three key sets of the independence test (profile 10.4).
//!
//! ```text
//! <home>/groups/<xid>/record.cbor   Stored::encode
//! <home>/groups/<xid>/bundle.cbor   the bundle the stored tip came from
//! <home>/groups/<xid>/urls.json     registrar and witness last used
//! <home>/operators/<id>.json        H, O, V
//! ```
//!
//! Every write is a temporary file, `fsync`, and a rename, mode 0600 in a
//! 0700 directory. Nothing here is secret; the record's integrity is the
//! filesystem's.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use identikey_group::{Key, Stored};
use serde::{Deserialize, Serialize};

use crate::wire;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("{0}: not a stored record")]
    Record(PathBuf),
    #[error("{0}: {1}")]
    Json(PathBuf, serde_json::Error),
}

type Result<T> = std::result::Result<T, StoreError>;

/// The client's home directory.
#[derive(Clone, Debug)]
pub struct Home {
    root: PathBuf,
}

/// The URLs a group was last used with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Urls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
}

/// The three key sets for one operator (profile 10.4), as stored. Keys are
/// base58.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySetsFile {
    /// `H`: held by the operator.
    #[serde(default)]
    pub held: BTreeSet<String>,
    /// `O`: the person's own keys outside the operator's hands.
    #[serde(default)]
    pub own: BTreeSet<String>,
    /// `V`: keys another member said are outside, with whose word.
    #[serde(default)]
    pub vouched: BTreeMap<String, String>,
}

/// The three key sets, as keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySets {
    pub held: BTreeSet<[u8; 32]>,
    pub own: BTreeSet<[u8; 32]>,
    pub vouched: BTreeMap<[u8; 32], String>,
}

impl KeySets {
    pub fn is_held(&self, k: &Key) -> bool {
        k.ed25519_bytes().is_some_and(|b| self.held.contains(b))
    }

    pub fn is_own(&self, k: &Key) -> bool {
        k.ed25519_bytes().is_some_and(|b| self.own.contains(b))
    }

    pub fn vouched_by(&self, k: &Key) -> Option<&str> {
        k.ed25519_bytes()
            .and_then(|b| self.vouched.get(b))
            .map(String::as_str)
    }

    /// Add keys a custody answer lists. Never removes one (profile 10.4).
    pub fn add_held<'a>(&mut self, keys: impl IntoIterator<Item = &'a Key>) -> usize {
        let before = self.held.len();
        for k in keys {
            if let Some(b) = k.ed25519_bytes() {
                self.held.insert(*b);
            }
        }
        self.held.len() - before
    }

    fn from_file(f: &KeySetsFile) -> KeySets {
        let one = |s: &String| wire::from_b58_32(s);
        KeySets {
            held: f.held.iter().filter_map(one).collect(),
            own: f.own.iter().filter_map(one).collect(),
            vouched: f
                .vouched
                .iter()
                .filter_map(|(k, w)| one(k).map(|b| (b, w.clone())))
                .collect(),
        }
    }

    fn to_file(&self) -> KeySetsFile {
        KeySetsFile {
            held: self.held.iter().map(|b| wire::b58(b)).collect(),
            own: self.own.iter().map(|b| wire::b58(b)).collect(),
            vouched: self
                .vouched
                .iter()
                .map(|(b, w)| (wire::b58(b), w.clone()))
                .collect(),
        }
    }
}

impl Home {
    pub fn new(root: impl Into<PathBuf>) -> Home {
        Home { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn group_dir(&self, xid: &[u8; 32]) -> PathBuf {
        self.root.join("groups").join(wire::b58(xid))
    }

    pub fn record_path(&self, xid: &[u8; 32]) -> PathBuf {
        self.group_dir(xid).join("record.cbor")
    }

    pub fn bundle_path(&self, xid: &[u8; 32]) -> PathBuf {
        self.group_dir(xid).join("bundle.cbor")
    }

    fn urls_path(&self, xid: &[u8; 32]) -> PathBuf {
        self.group_dir(xid).join("urls.json")
    }

    fn operator_path(&self, id: &str) -> PathBuf {
        let safe: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.root.join("operators").join(format!("{safe}.json"))
    }

    /// The stored record, or `None` when the client has none for the XID.
    pub fn record(&self, xid: &[u8; 32]) -> Result<Option<Stored>> {
        let p = self.record_path(xid);
        match fs::read(&p) {
            Ok(b) => Stored::decode(&b)
                .map(Some)
                .map_err(|_| StoreError::Record(p)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Io(p, e)),
        }
    }

    /// Persist the record the verifier returned. Done before acting on its
    /// verdict (§14).
    pub fn put_record(&self, xid: &[u8; 32], s: &Stored) -> Result<()> {
        write_atomic(&self.record_path(xid), &s.encode())
    }

    /// The bundle the stored tip came from.
    pub fn bundle(&self, xid: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        read_opt(&self.bundle_path(xid))
    }

    pub fn put_bundle(&self, xid: &[u8; 32], b: &[u8]) -> Result<()> {
        write_atomic(&self.bundle_path(xid), b)
    }

    pub fn urls(&self, xid: &[u8; 32]) -> Result<Urls> {
        let p = self.urls_path(xid);
        match read_opt(&p)? {
            Some(b) => serde_json::from_slice(&b).map_err(|e| StoreError::Json(p, e)),
            None => Ok(Urls::default()),
        }
    }

    pub fn put_urls(&self, xid: &[u8; 32], u: &Urls) -> Result<()> {
        let p = self.urls_path(xid);
        let b = serde_json::to_vec_pretty(u).map_err(|e| StoreError::Json(p.clone(), e))?;
        write_atomic(&p, &b)
    }

    /// Every group the client keeps a record for.
    pub fn groups(&self) -> Result<Vec<[u8; 32]>> {
        let dir = self.root.join("groups");
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StoreError::Io(dir, e)),
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            if let Some(x) = e.file_name().to_str().and_then(wire::from_b58_32) {
                out.push(x);
            }
        }
        out.sort();
        Ok(out)
    }

    pub fn key_sets(&self, operator: &str) -> Result<KeySets> {
        let p = self.operator_path(operator);
        match read_opt(&p)? {
            Some(b) => {
                let f: KeySetsFile =
                    serde_json::from_slice(&b).map_err(|e| StoreError::Json(p, e))?;
                Ok(KeySets::from_file(&f))
            }
            None => Ok(KeySets::default()),
        }
    }

    pub fn put_key_sets(&self, operator: &str, k: &KeySets) -> Result<()> {
        let p = self.operator_path(operator);
        let b =
            serde_json::to_vec_pretty(&k.to_file()).map_err(|e| StoreError::Json(p.clone(), e))?;
        write_atomic(&p, &b)
    }

    /// Every operator id with key sets kept.
    pub fn operators(&self) -> Result<Vec<String>> {
        let dir = self.root.join("operators");
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StoreError::Io(dir, e)),
        };
        let mut out: Vec<String> = rd
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".json"))
                    .map(str::to_owned)
            })
            .collect();
        out.sort();
        Ok(out)
    }
}

fn read_opt(p: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StoreError::Io(p.to_path_buf(), e)),
    }
}

fn make_dir(dir: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| StoreError::Io(dir.to_path_buf(), e))
}

/// Write `bytes` to `path` so that a crash leaves the old file or the new
/// one, never part of either.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    make_dir(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let io = |e| StoreError::Io(tmp.clone(), e);
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    fs::rename(&tmp, path).map_err(|e| StoreError::Io(path.to_path_buf(), e))?;
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use identikey_group::StoredTip;

    #[test]
    fn record_and_key_sets_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let h = Home::new(d.path());
        let x = [3u8; 32];
        assert_eq!(h.record(&x).unwrap(), None);
        let s = Stored {
            tip: Some(StoredTip {
                seq: 4,
                entry_hash: [8; 32],
            }),
            ..Default::default()
        };
        h.put_record(&x, &s).unwrap();
        assert_eq!(h.record(&x).unwrap(), Some(s));
        let mut k = KeySets::default();
        k.add_held([&Key::Ed25519([1; 32])]);
        k.vouched.insert([2; 32], "bob".into());
        h.put_key_sets("op", &k).unwrap();
        assert_eq!(h.key_sets("op").unwrap(), k);
        assert_eq!(h.groups().unwrap(), vec![x]);
    }
}
