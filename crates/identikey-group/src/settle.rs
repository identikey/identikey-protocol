//! Settlement under `witness-v1` (§9): the receipt and exit-receipt
//! transcripts, whether a receipt is a settlement record, and when an exit
//! receipt is admissible (§9.4).

use core::fmt;

use crate::{
    check::Applied,
    key::{self, Key},
    state::State,
};

/// Domain label of a receipt (§9).
pub const SETTLE_LABEL: &[u8] = b"identikey/group/settle/v1";
/// Domain label of an exit receipt (§9.4).
pub const EXIT_LABEL: &[u8] = b"identikey/group/exit/v1";

/// Which label and which key a receipt uses: `by` in a `Settled` (§13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum By {
    /// The witness key, label `identikey/group/settle/v1`.
    Witness,
    /// The prior policy's exit key, label `identikey/group/exit/v1`.
    Exit,
}

impl By {
    pub const fn as_str(self) -> &'static str {
        match self {
            By::Witness => "witness",
            By::Exit => "exit",
        }
    }

    pub fn from_text(by: &str) -> Option<By> {
        match by {
            "witness" => Some(By::Witness),
            "exit" => Some(By::Exit),
            _ => None,
        }
    }

    /// The domain label this receipt is signed under.
    pub const fn label(self) -> &'static [u8] {
        match self {
            By::Witness => SETTLE_LABEL,
            By::Exit => EXIT_LABEL,
        }
    }
}

/// `label 0x00 || xid || seq:u64 || entry_hash || time:u64` (§2, §9, §9.4).
pub fn transcript(by: By, xid: &[u8; 32], seq: u64, entry_hash: &[u8; 32], time: u64) -> Vec<u8> {
    let mut t = Vec::with_capacity(by.label().len().saturating_add(81));
    t.extend_from_slice(by.label());
    t.push(0);
    t.extend_from_slice(xid);
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(entry_hash);
    t.extend_from_slice(&time.to_be_bytes());
    t
}

/// Why a receipt is not a settlement record. The entry it is on, if valid and
/// approved, is pending (§9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SettleFault {
    /// The receipt does not verify under the admissible key over this entry's
    /// transcript: another key, another group, another sequence, another
    /// entry, or another time.
    ReceiptInvalid,
    /// The receipt's time is later than the entry's `exp` (§8.6).
    ReceiptExpired,
    /// An exit receipt on a witness-only replacement whose prior policy has
    /// no `exit` key (§9.4).
    ExitAbsent,
    /// An exit receipt on an entry other than a witness-only replacement,
    /// the founding entry included (§9.4).
    ExitNotAdmissible,
}

impl SettleFault {
    pub const ALL: &'static [SettleFault] = &[
        SettleFault::ReceiptInvalid,
        SettleFault::ReceiptExpired,
        SettleFault::ExitAbsent,
        SettleFault::ExitNotAdmissible,
    ];

    /// The stable name a vector file uses.
    pub const fn name(self) -> &'static str {
        match self {
            SettleFault::ReceiptInvalid => "receipt-invalid",
            SettleFault::ReceiptExpired => "receipt-expired",
            SettleFault::ExitAbsent => "exit-absent",
            SettleFault::ExitNotAdmissible => "exit-not-admissible",
        }
    }

    pub fn from_name(name: &str) -> Option<SettleFault> {
        SettleFault::ALL.iter().copied().find(|f| f.name() == name)
    }
}

impl fmt::Display for SettleFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.name()) }
}

/// A receipt as a bundle carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub by: By,
    pub time: u64,
    pub sig: [u8; 64],
}

/// Whether the witness-only replacement rule of §9.4 holds: the state after
/// the entry differs from the prior state in `seq` and `policy.witness`, and
/// in nothing else. The exit key is then necessarily unchanged.
pub fn witness_only_replacement(prior: &State, next: &State) -> bool {
    if next.roster != prior.roster || next.grants != prior.grants {
        return false;
    }
    if next.policy.witness == prior.policy.witness {
        return false;
    }
    let mut same = next.policy.clone();
    same.witness = prior.policy.witness.clone();
    same == prior.policy
}

/// Whether `receipt` is a settlement record for `applied` (§9).
///
/// `prior` is the state before the entry, `None` for the founding entry. The
/// admissible key is the prior policy's witness, or for the founding entry
/// the witness it names. An exit receipt is admissible only on a
/// `group.policy` entry that replaces the witness and nothing else, and is
/// checked under the prior policy's exit key. The receipt's time must not be
/// later than the entry's `exp`; the founding entry has none.
pub fn settles(
    xid: &[u8; 32],
    prior: Option<&State>,
    applied: &Applied,
    receipt: &Receipt,
) -> Result<(), SettleFault> {
    let key: &Key = match (receipt.by, prior) {
        (By::Witness, Some(p)) => &p.policy.witness,
        (By::Witness, None) => &applied.state.policy.witness,
        (By::Exit, None) => return Err(SettleFault::ExitNotAdmissible),
        (By::Exit, Some(p)) => {
            // Admissibility first: `exit-absent` is only for a witness-only
            // replacement whose prior policy has no exit key (§17.1).
            if applied.kind != crate::entry::Kind::Policy
                || !witness_only_replacement(p, &applied.state)
            {
                return Err(SettleFault::ExitNotAdmissible);
            }
            p.policy.exit.as_ref().ok_or(SettleFault::ExitAbsent)?
        }
    };
    if !receipt_verifies(key, xid, applied.seq, applied.entry_hash(), receipt) {
        return Err(SettleFault::ReceiptInvalid);
    }
    if applied.exp.is_some_and(|exp| receipt.time > exp) {
        return Err(SettleFault::ReceiptExpired);
    }
    Ok(())
}

/// The receipt's signature verifies under `key` over its transcript (§2.1).
/// A key that is not a valid v1 key verifies nothing.
pub fn receipt_verifies(
    key: &Key,
    xid: &[u8; 32],
    seq: u64,
    entry_hash: &[u8; 32],
    receipt: &Receipt,
) -> bool {
    let Ok(vk) = key.v1() else { return false };
    key::verify_strict(
        &vk,
        &transcript(receipt.by, xid, seq, entry_hash, receipt.time),
        &receipt.sig,
    )
}
