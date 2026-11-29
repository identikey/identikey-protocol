//! Why an entry is rejected, and why it is unreadable.
//!
//! Every [`Reason`] has a stable string name ([`Reason::name`]). Vector files
//! name a rejection by that string, so a name is never changed once it has
//! been written into a vector. The variants are grouped by the step of §14 at
//! which they are found.

use core::fmt;

/// One rule of the standard that an entry broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    // --- §14 step 1: the bytes of §4.1 and §4.3 -----------------------------
    /// The signed entry is longer than 65,536 bytes (§4.3, §5.4).
    EntryTooLarge,
    /// Not one deterministic CBOR item: malformed, not dCBOR, nested too
    /// deeply, trailing bytes, or bytes that do not re-encode identically.
    EntryEncoding,
    /// dCBOR, but not the signed-entry envelope of §4.3.
    EntryEnvelope,
    /// An entry with no `'signed'` assertion (§4).
    EntryUnsigned,
    /// An elided element anywhere in the entry (§4.1).
    EntryElided,
    /// An assertion on the content, or an outer assertion whose predicate is
    /// not `'signed'` (§4.1, §4.3).
    EntryAssertion,
    /// A `'signed'` object that is not an Ed25519 signature in the layout of
    /// §4.3, such as ML-DSA (§2.1).
    SignatureAlgorithm,
    /// Signature assertions not in ascending assertion-digest order (§4.3).
    SignatureOrder,
    /// The same signature assertion twice (§4.3).
    SignatureRepeated,
    /// The core map is not the seven pairs of §4.1 with their types.
    EntryCore,
    /// A parent count other than zero for `group.found` and one otherwise
    /// (§4.1).
    EntryParents,
    /// The body is not canonical dCBOR (§4.1).
    BodyEncoding,

    // --- §14 step 2: identity and position ----------------------------------
    /// `group.found` where a successor is expected, or a later kind where the
    /// founding entry is expected (§4).
    KindPosition,
    /// The founding entry has a kind this verifier does not implement (§15).
    FoundingUnreadable,
    /// The founding policy names a mechanism or visibility value v1 does not
    /// accept (§5.3).
    MechanismUnknown,
    /// The founding entry bytes do not hash to the XID (§3).
    XidMismatch,
    /// `group` is not the XID (§14 step 2).
    GroupMismatch,
    /// `seq` is not the prior `seq` plus one (§14 step 2).
    SeqMismatch,
    /// The parent is not the predecessor's entry hash (§14 step 2, §15).
    ParentMismatch,

    // --- §14 step 3: shape rules of §5.2 ------------------------------------
    /// A value of the wrong CBOR type.
    ShapeType,
    /// A required map key is missing.
    ShapeMissingKey,
    /// A map key the shape does not name (every map is closed).
    ShapeUnknownKey,
    /// An array not sorted ascending.
    ShapeUnsorted,
    /// An array with a repeated element.
    ShapeDuplicate,
    /// `set`, `drop`, or `keep` present and empty.
    ShapeEmptyOptional,
    /// `roster`, `keys`, or `roles` empty.
    ShapeEmptyRequired,
    /// An XID, group, grant digest, or state digest that is not 32 bytes, or
    /// a salt that is not 16 bytes.
    ShapeLength,
    /// A role that is not 1 to 32 bytes from `a-z`, `0-9`, and `-`.
    ShapeRole,
    /// A founding body whose `v` is not 1.
    ShapeVersion,
    /// A `k` that is not a number, `"majority"`, or `"all"` (§5.3).
    ThresholdForm,
    /// A bare key that is not 32 bytes (§2.2).
    KeyLength,
    /// A key that is neither a byte string nor the closed `{alg, key}` map.
    KeyShape,
    /// An Ed25519 key written as a map (§2.2, one encoding per key).
    KeyEd25519Map,
    /// A key in the tagged form, which `quorum-v1` and `witness-v1` do not
    /// accept (§2.2).
    KeyTaggedForm,
    /// 32 bytes that do not decode to a curve point (§2.1).
    KeyNotAPoint,
    /// 32 bytes that decode but are not the canonical encoding (§2.1).
    KeyNonCanonical,
    /// A point of small order (§2.1).
    KeyWeak,

    // --- §14 step 4: signatures (§4.4) and limits (§5.4) --------------------
    /// A member with more than 8 keys.
    LimitMemberKeys,
    /// A roster of more than 256 members.
    LimitMembers,
    /// A founding roster of more than 64 keys.
    LimitFoundingKeys,
    /// More than 64 signatures by old keys.
    LimitOldSignatures,
    /// More than 16 added keys.
    LimitAddedKeys,
    /// The number of supplied keys is not the number of signatures (§4.3).
    SignatureKeyCount,
    /// A signature that does not verify under the key supplied for it.
    SignatureInvalid,
    /// A supplied key that is not a candidate key (§4.4).
    SignatureUnattributable,
    /// One key supplied for two signatures (§4.4).
    KeyRepeated,
    /// `actor` is not a key of a member of the state before the entry, or of
    /// the founding roster (§4.4).
    ActorNotMember,
    /// `actor` did not sign the entry (§4.4).
    ActorNotSigner,

    // --- §14 step 5: transition (§6) and roster rules (§7) ------------------
    /// A `group.roster` entry with neither `set` nor `drop`.
    RosterNoChange,
    /// An `xid` in both `set` and `drop`.
    RosterSetAndDrop,
    /// A `drop` that names no present member.
    RosterDropAbsent,
    /// A `set` member identical to the member already present.
    RosterSetUnchanged,
    /// A key under one member before the entry and under another after it.
    RosterKeyMoved,
    /// A `keep` digest that is not standing.
    KeepNotStanding,
    /// A `group.delegate` whose digest is already standing.
    DelegateStanding,
    /// A `group.revoke` whose digest is not standing.
    RevokeNotStanding,
    /// A result equal to the prior state apart from `seq`.
    NoOp,
    /// A key under two members in the resulting state (§7).
    KeyShared,
    /// The witness key is a member key (§7).
    WitnessIsMemberKey,
    /// The exit key is a member key (§7).
    ExitIsMemberKey,
    /// The exit key is the witness key (§7).
    ExitIsWitness,

    // --- §14 step 6: quorum-v1 (§8) -----------------------------------------
    /// The policy has no rule for this kind (§8).
    RuleAbsent,
    /// The rule for the kind is not met (§8).
    RuleNotMet,
    /// A rule that names a role the roster entry affects is not met (§8.3).
    GuardNotMet,
    /// In the resulting state a rule's role has no holder (§8.4).
    LockoutNoHolder,
    /// In the resulting state a numeric `k` is zero (§8.4).
    LockoutKZero,
    /// In the resulting state a numeric `k` exceeds the role's holders (§8.4).
    LockoutKAboveHolders,
    /// In the resulting state a rule needs more than 48 members (§8.4).
    LockoutOver48,
    /// A member who gains a role did not sign (§8.5).
    AcceptanceMemberUnsigned,
    /// An added key did not sign (§8.5).
    AcceptanceKeyUnsigned,

    // --- §14 step 7 ---------------------------------------------------------
    /// The replayed state digest is not the body's `state` (§5.1).
    StateDigestMismatch,

    // --- §15 checks 1 to 3 --------------------------------------------------
    /// An unreadable entry whose old-key signatures do not meet the prior
    /// `policy` rule (§15 check 3).
    UnreadableNotApproved,

    // --- stage 2: settlement, bundle, head (§9, §10, §13, §15) --------------
    /// The bundle is not one deterministic CBOR item (§2, §13).
    BundleEncoding,
    /// The bundle, a `Settled`, or the head is not the shape of §13: a closed
    /// map with the types and lengths given there, `v` 1, `by` `witness` or
    /// `exit`, no empty array.
    BundleShape,
    /// An unreadable entry that passed §15 checks 1 to 3 has no receipt by the
    /// witness of the policy before it (§15 check 4). Not established.
    UnreadableUnsettled,
    /// An established unreadable entry (§15): the group is unsupported from
    /// this sequence. The one rejection that is about the group and stored.
    Unsupported,
    /// The chain's entry at this sequence has no settlement record and a rival
    /// at the same sequence has one (§9): the rival is effective and the
    /// chain's entry is rejected.
    SiblingSettled,
    /// The log does not extend the stored head, and the stored record holds
    /// no tip (§10).
    HeadRollback,
    /// The head's sequence is past the last settled entry (§10).
    HeadPastChain,
    /// The head's entry hash is not the entry at its sequence (§10, §13).
    HeadEntryMismatch,
    /// The head does not verify under the witness of the state at its
    /// sequence (§10).
    HeadSignature,
    /// The head's time is more than 60 seconds ahead of the verifier's clock
    /// (§10).
    HeadFuture,
    /// The verifier sent a nonce and the head does not carry it (§10).
    HeadNonce,
    /// A member with more than 16 roles (§5.4).
    LimitMemberRoles,
    /// A `group.delegate` when 1,024 grants already stand (§5.4, §6).
    LimitGrants,
    /// The bundle does not have the stored tip entry at the tip's sequence
    /// (§10).
    TipRollback,
    /// The bundle is over the cap the caller gave (§13).
    BundleTooLarge,
}

impl Reason {
    /// Every reason, in declaration order.
    pub const ALL: &'static [Reason] = &[
        Reason::EntryTooLarge,
        Reason::EntryEncoding,
        Reason::EntryEnvelope,
        Reason::EntryUnsigned,
        Reason::EntryElided,
        Reason::EntryAssertion,
        Reason::SignatureAlgorithm,
        Reason::SignatureOrder,
        Reason::SignatureRepeated,
        Reason::EntryCore,
        Reason::EntryParents,
        Reason::BodyEncoding,
        Reason::KindPosition,
        Reason::FoundingUnreadable,
        Reason::MechanismUnknown,
        Reason::XidMismatch,
        Reason::GroupMismatch,
        Reason::SeqMismatch,
        Reason::ParentMismatch,
        Reason::ShapeType,
        Reason::ShapeMissingKey,
        Reason::ShapeUnknownKey,
        Reason::ShapeUnsorted,
        Reason::ShapeDuplicate,
        Reason::ShapeEmptyOptional,
        Reason::ShapeEmptyRequired,
        Reason::ShapeLength,
        Reason::ShapeRole,
        Reason::ShapeVersion,
        Reason::ThresholdForm,
        Reason::KeyLength,
        Reason::KeyShape,
        Reason::KeyEd25519Map,
        Reason::KeyTaggedForm,
        Reason::KeyNotAPoint,
        Reason::KeyNonCanonical,
        Reason::KeyWeak,
        Reason::LimitMemberKeys,
        Reason::LimitMembers,
        Reason::LimitFoundingKeys,
        Reason::LimitOldSignatures,
        Reason::LimitAddedKeys,
        Reason::SignatureKeyCount,
        Reason::SignatureInvalid,
        Reason::SignatureUnattributable,
        Reason::KeyRepeated,
        Reason::ActorNotMember,
        Reason::ActorNotSigner,
        Reason::RosterNoChange,
        Reason::RosterSetAndDrop,
        Reason::RosterDropAbsent,
        Reason::RosterSetUnchanged,
        Reason::RosterKeyMoved,
        Reason::KeepNotStanding,
        Reason::DelegateStanding,
        Reason::RevokeNotStanding,
        Reason::NoOp,
        Reason::KeyShared,
        Reason::WitnessIsMemberKey,
        Reason::ExitIsMemberKey,
        Reason::ExitIsWitness,
        Reason::RuleAbsent,
        Reason::RuleNotMet,
        Reason::GuardNotMet,
        Reason::LockoutNoHolder,
        Reason::LockoutKZero,
        Reason::LockoutKAboveHolders,
        Reason::LockoutOver48,
        Reason::AcceptanceMemberUnsigned,
        Reason::AcceptanceKeyUnsigned,
        Reason::StateDigestMismatch,
        Reason::UnreadableNotApproved,
        Reason::BundleEncoding,
        Reason::BundleShape,
        Reason::UnreadableUnsettled,
        Reason::Unsupported,
        Reason::SiblingSettled,
        Reason::HeadRollback,
        Reason::HeadPastChain,
        Reason::HeadEntryMismatch,
        Reason::HeadSignature,
        Reason::HeadFuture,
        Reason::HeadNonce,
        Reason::LimitMemberRoles,
        Reason::LimitGrants,
        Reason::TipRollback,
        Reason::BundleTooLarge,
    ];

    /// The stable name a vector file uses for this reason.
    pub const fn name(self) -> &'static str {
        match self {
            Reason::EntryTooLarge => "entry-too-large",
            Reason::EntryEncoding => "entry-encoding",
            Reason::EntryEnvelope => "entry-envelope",
            Reason::EntryUnsigned => "entry-unsigned",
            Reason::EntryElided => "entry-elided",
            Reason::EntryAssertion => "entry-assertion",
            Reason::SignatureAlgorithm => "signature-algorithm",
            Reason::SignatureOrder => "signature-order",
            Reason::SignatureRepeated => "signature-repeated",
            Reason::EntryCore => "entry-core",
            Reason::EntryParents => "entry-parents",
            Reason::BodyEncoding => "body-encoding",
            Reason::KindPosition => "kind-position",
            Reason::FoundingUnreadable => "founding-unreadable",
            Reason::MechanismUnknown => "mechanism-unknown",
            Reason::XidMismatch => "xid-mismatch",
            Reason::GroupMismatch => "group-mismatch",
            Reason::SeqMismatch => "seq-mismatch",
            Reason::ParentMismatch => "parent-mismatch",
            Reason::ShapeType => "shape-type",
            Reason::ShapeMissingKey => "shape-missing-key",
            Reason::ShapeUnknownKey => "shape-unknown-key",
            Reason::ShapeUnsorted => "shape-unsorted",
            Reason::ShapeDuplicate => "shape-duplicate",
            Reason::ShapeEmptyOptional => "shape-empty-optional",
            Reason::ShapeEmptyRequired => "shape-empty-required",
            Reason::ShapeLength => "shape-length",
            Reason::ShapeRole => "shape-role",
            Reason::ShapeVersion => "shape-version",
            Reason::ThresholdForm => "threshold-form",
            Reason::KeyLength => "key-length",
            Reason::KeyShape => "key-shape",
            Reason::KeyEd25519Map => "key-ed25519-map",
            Reason::KeyTaggedForm => "key-tagged-form",
            Reason::KeyNotAPoint => "key-not-a-point",
            Reason::KeyNonCanonical => "key-non-canonical",
            Reason::KeyWeak => "key-weak",
            Reason::LimitMemberKeys => "limit-member-keys",
            Reason::LimitMembers => "limit-members",
            Reason::LimitFoundingKeys => "limit-founding-keys",
            Reason::LimitOldSignatures => "limit-old-signatures",
            Reason::LimitAddedKeys => "limit-added-keys",
            Reason::SignatureKeyCount => "signature-key-count",
            Reason::SignatureInvalid => "signature-invalid",
            Reason::SignatureUnattributable => "signature-unattributable",
            Reason::KeyRepeated => "key-repeated",
            Reason::ActorNotMember => "actor-not-member",
            Reason::ActorNotSigner => "actor-not-signer",
            Reason::RosterNoChange => "roster-no-change",
            Reason::RosterSetAndDrop => "roster-set-and-drop",
            Reason::RosterDropAbsent => "roster-drop-absent",
            Reason::RosterSetUnchanged => "roster-set-unchanged",
            Reason::RosterKeyMoved => "roster-key-moved",
            Reason::KeepNotStanding => "keep-not-standing",
            Reason::DelegateStanding => "delegate-standing",
            Reason::RevokeNotStanding => "revoke-not-standing",
            Reason::NoOp => "no-op",
            Reason::KeyShared => "key-shared",
            Reason::WitnessIsMemberKey => "witness-is-member-key",
            Reason::ExitIsMemberKey => "exit-is-member-key",
            Reason::ExitIsWitness => "exit-is-witness",
            Reason::RuleAbsent => "rule-absent",
            Reason::RuleNotMet => "rule-not-met",
            Reason::GuardNotMet => "guard-not-met",
            Reason::LockoutNoHolder => "lockout-no-holder",
            Reason::LockoutKZero => "lockout-k-zero",
            Reason::LockoutKAboveHolders => "lockout-k-above-holders",
            Reason::LockoutOver48 => "lockout-over-48",
            Reason::AcceptanceMemberUnsigned => "acceptance-member-unsigned",
            Reason::AcceptanceKeyUnsigned => "acceptance-key-unsigned",
            Reason::StateDigestMismatch => "state-digest-mismatch",
            Reason::UnreadableNotApproved => "unreadable-not-approved",
            Reason::BundleEncoding => "bundle-encoding",
            Reason::BundleShape => "bundle-shape",
            Reason::UnreadableUnsettled => "unreadable-unsettled",
            Reason::Unsupported => "unsupported",
            Reason::SiblingSettled => "sibling-settled",
            Reason::HeadRollback => "head-rollback",
            Reason::HeadPastChain => "head-past-chain",
            Reason::HeadEntryMismatch => "head-entry-mismatch",
            Reason::HeadSignature => "head-signature",
            Reason::HeadFuture => "head-future",
            Reason::HeadNonce => "head-nonce",
            Reason::LimitMemberRoles => "limit-member-roles",
            Reason::LimitGrants => "limit-grants",
            Reason::TipRollback => "tip-rollback",
            Reason::BundleTooLarge => "bundle-too-large",
        }
    }

    /// The reason a name stands for, if any.
    pub fn from_name(name: &str) -> Option<Reason> {
        Reason::ALL.iter().copied().find(|r| r.name() == name)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.name()) }
}

/// An entry rejected as evidence, with the sequence it was presented at.
///
/// `seq` is the position of the entry in the chain being checked: 0 for the
/// founding entry, the predecessor's `seq` plus one otherwise. It is known
/// even when the entry's own bytes cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("entry at sequence {seq} rejected: {reason}")]
pub struct Rejected {
    pub seq: u64,
    pub reason: Reason,
}

/// Why an entry is unreadable to this verifier (§15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unreadable {
    /// A kind this verifier does not implement.
    Kind,
    /// A `group.policy` entry whose `mech` names a slot or a value v1 does
    /// not know.
    Mechanism,
    /// A `group.policy` entry whose `visibility` is a value v1 does not know.
    Visibility,
}

impl Unreadable {
    /// Every value, in declaration order.
    pub const ALL: &'static [Unreadable] =
        &[Unreadable::Kind, Unreadable::Mechanism, Unreadable::Visibility];

    /// The stable name a vector file uses.
    pub const fn name(self) -> &'static str {
        match self {
            Unreadable::Kind => "unknown-kind",
            Unreadable::Mechanism => "unknown-mechanism",
            Unreadable::Visibility => "unknown-visibility",
        }
    }
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.name()) }
}
