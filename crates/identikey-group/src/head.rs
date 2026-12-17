//! The head (§10): a witness's signed statement of the last entry it saw.

/// Domain label of a head (§10).
pub const HEAD_LABEL: &[u8] = b"identikey/group/head/v1";
/// How far a head's time may be ahead of the verifier's clock (§10).
pub const MAX_FUTURE: u64 = 60;

/// A head as a bundle carries it: `{seq, entry, time, nonce, sig}` (§13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Head {
    pub seq: u64,
    /// The entry hash at `seq`.
    pub entry: [u8; 32],
    pub time: u64,
    /// All zero when the head answers no challenge.
    pub nonce: [u8; 32],
    pub sig: [u8; 64],
}

/// `"identikey/group/head/v1" 0x00 || xid || seq:u64 || entry_hash || time:u64
/// || nonce` (§10).
pub fn transcript(
    xid: &[u8; 32],
    seq: u64,
    entry_hash: &[u8; 32],
    time: u64,
    nonce: &[u8; 32],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(HEAD_LABEL.len().saturating_add(113));
    t.extend_from_slice(HEAD_LABEL);
    t.push(0);
    t.extend_from_slice(xid);
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(entry_hash);
    t.extend_from_slice(&time.to_be_bytes());
    t.extend_from_slice(nonce);
    t
}

/// A head's age (§10): the verifier's clock minus the head's time, and zero
/// when the head's time is ahead.
pub fn age(now: u64, time: u64) -> u64 { now.saturating_sub(time) }

/// Whether a head's time is more than 60 seconds ahead of `now` (§10).
pub fn too_far_ahead(now: u64, time: u64) -> bool { time.saturating_sub(now) > MAX_FUTURE }
