# add-ikey-group design

## Shape

```
ikey (bin)  ── clap, wallet, prompts, text/JSON output
   │
   └── identikey-group-client (lib)
          wire        profile shapes (Tip, Proposal, Signature, Placed,
                      Service, ProposalView, GroupView, Error, custody)
                      and reading Settled / Head / bundle members
          transport   Transport trait; Http (ureq, blocking)
          service     Registrar and Witness: one fn per route
          store       Home: per-group record, kept bundle, URLs;
                      per-operator key sets
          model       body readers and the next state, for building
                      and showing entries (checked, see below)
          flow        profile section 8: read, propose, sign, settle,
                      found, exit, catch-up, tip-rollback delivery
          independence profile 10.4, a pure function
          memory      (feature memory-server) in-memory registrar and
                      witness, over loopback HTTP or in-process
   │
   └── identikey-group  every check, encoding, signature, verdict
```

The client crate exists so the journey node and other programs can
drive a group without the CLI.

## Decisions (forks this change settles)

1. **A library crate, `identikey-group-client`.** The flows are not
   CLI-specific, and the journey node (rd3.6) and Lightning Admin can
   call them. `ikey` is a thin layer over it.
2. **HTTP client: `ureq` 3, blocking, no default features, rustls with
   the ring provider, roots from `rustls-native-certs`.** The defaults
   pull `webpki-roots` (CDLA-Permissive-2.0), which `deny.toml`
   refuses, and so does `rustls-platform-verifier` through
   `webpki-root-certs`. Checked with `cargo deny check licenses`.
   Plain `http` is refused unless the host is a loopback address
   (profile 2.1). Non-2xx statuses are read as bodies, not errors.
3. **Test server in the client crate behind `memory-server`.** Both
   the crate's tests and `ikey`'s tests need it; a feature keeps
   `tiny_http` out of every normal build. It serves a registrar at
   `{base}/r` and a witness at `{base}/w`: two base URLs (profile
   2.1). It implements the registrar routes and the witness's settle,
   head, delivery (chain extension and known), read, service and
   custody routes. It does not implement recovery, findings at the
   witness, admission, or limits. Test hooks: truncate the registrar's
   chain, tamper with a stored proposal, set the custody answer.
4. **Where state lives.** A home directory: `--home`, else
   `IKEY_GROUP_HOME`, else the platform data directory of the wallet
   (`io.identikey.identikey`) joined with `groups`.

   ```
   <home>/groups/<xid>/record.cbor   Stored::encode (§14, §17 bytes)
   <home>/groups/<xid>/bundle.cbor   the bundle the stored tip came from
   <home>/groups/<xid>/urls.json     registrar and witness last used
   <home>/operators/<id>.json        H, O, V for one operator
   ```

   Every write is a temporary file, `fsync`, and rename, mode 0600 in
   a 0700 directory. The files hold public data only: no secret is
   written outside the wallet. The record is not in the wallet,
   because putting it there would change what the wallet holds and
   force a password for every read. Its integrity is the filesystem's.
   An attacker who can rewrite the home directory can roll the record
   back; the same attacker can replace the `ikey` binary.
5. **Operator identity.** The key sets are per operator. By default a
   group's operator id is the base58 of the witness key the state
   names; `--operator <id>` overrides it on every command, so a person
   can file two witness keys of one operator under one id. A custody
   answer is filed under the operator of the witness that gave it.
6. **The person's statements.** `keys own <identity>` puts a wallet
   identity's key in O (the key must be in the person's wallet);
   `keys vouch <key> --word-of <who>` puts a key in V with whose word
   it is; `keys held <key>` puts a key in H; only `keys unheld <key>`
   takes one out of H. `add-key --outside` is the person's statement
   about the key just added from their wallet. Nothing else writes O
   or V.
7. **No default rule** (campaign DECISION 5). `found` requires
   `--policy` and `--roster`; `--delegate` and `--revoke` are optional
   because the standard makes them optional.
8. **A rule on the command line** is `K/ROLE`, where `K` is a number,
   `majority`, or `all`.
9. **A member on the command line** is `XID:ROLE[,ROLE]:KEY[,KEY]`.
   `XID` is base58 of 32 bytes. `KEY` is base58 of an Ed25519 key or
   `@name` for a wallet identity. The wallet has no XIDs, so the CLI
   does not invent one.
10. **Text identifiers** are base58 (XID, entry hash, key, grant
    digest), as `docs/standards/encoding-conventions.md` says for
    identifiers. A proposal, a signature and a `Settled` in a file are
    the profile's deterministic CBOR, so a file and a request body are
    the same bytes.
11. **Passing a proposal without a shared registrar.** `--out FILE`
    writes a `Proposal`; `approve --in FILE --out FILE` adds the
    person's signature, merged in wire order; `submit --in FILE`
    posts it later. Any party can add signatures this way, which is
    also the seam for the managed approval ceremony.
12. **Confirmation.** A signature cannot be withdrawn (§8.6). Before it
    signs, a command prints what the entry does and, where the entry
    touches the policy, roster, or exit, the independence test. Then
    every command that signs (`found`, `propose`, `approve`,
    `add-key`, `exit`) asks, whatever the test says; `--yes` answers
    for a script. On a terminal it prompts. With `--json`, or without
    a terminal, and without `--yes`, it refuses. `settle` and
    `deliver` sign nothing and do not ask.
13. **Output.** Text for a person. `--json` prints one JSON object per
    command, with identifiers in base58. Exit status: 0 done, 1 error
    or refusal, 2 a verdict other than accept from `verify`.
14. **Times.** `exp` is `--exp UNIX` or `--ttl SECONDS`, default seven
    days. `hlc` is the clock in milliseconds and 0. The clock is the
    system clock.
15. **Grants kept by a policy entry.** `propose policy` keeps every
    standing grant unless `--keep DIGEST` lists a subset or
    `--void-grants` drops them. A witness replacement has to keep them
    all (§9.4), and voiding grants by default would surprise.
16. **Settling after approval.** When a signature makes a proposal
    approved and a witness is known, `approve` settles it and delivers
    it, unless `--no-settle`. `settle` does the same for an approved
    proposal on its own.

## Body readers and the next state (a gap in the crate's surface)

The crate's body readers and state transitions are `pub(crate)`. A
client needs both: to write a body's `state` digest it needs the state
after the entry, and to show an open proposal and run the independence
test on it it needs the body. This change may not edit the crate.

So `model` reads bodies into the crate's own public types and
computes the next state with the transitions of §6. Two checks keep it
honest:

- A body read by `model` is re-encoded with the crate's `to_cbor` and
  must give the same bytes. Deterministic CBOR has one encoding, so
  equal bytes mean the reader read exactly what is there. Otherwise
  the client says it cannot read the entry and does not sign.
- Every entry the client signs to completion is checked by
  `check_entry` or `check_founding`, whose step 7 compares the state
  digest the crate computes with the one the body carries. A model
  that disagreed with the crate would be refused there, before it is
  settled. Tests build every kind of entry through `model` and require
  the crate to approve it.

This is reported to the orchestrator as a fact: a public
`next_state` and body readers in `identikey-group` would remove
`model`.

## Flows (profile section 8)

**Read.** Load the record (or start one from `--trust-tip SEQ:ENTRY`
when none exists). Fetch the bundle from the registrar or a file. When
a witness is known, ask it for a head with a fresh random nonce,
replace the bundle's `head` with it, and verify with the nonce. On
`head-past-chain`, catch up as 8.2 says, at most four rounds. Persist
the returned record before anything else. Keep the bundle when the
stored tip moved. On `tip-rollback`, keep the record, deliver the
entries of the kept bundle to the registrar in order (8.6), and read
again once.

**Propose.** Needs a read with verdict accept and a stored tip equal to
the chain's last entry (no settled rival past it). Build the body on
that state, sign with the proposer's wallet key and any `--sign-with`
keys, check it (open or approved, else refuse), then post or write.

**Approve.** Decode `op` itself; refuse when its entry hash is not the
proposal's name, when its parent is not the verified tip, or when it is
neither open nor approved. Print kind, changes, grant digest, `exp`,
and the signatures so far; run the independence test when it changes
the roster, the `policy` rule, the witness, or the exit key; confirm;
sign `sign_digest` computed from the decoded entry; post the signature
or merge it into the file.

**Settle.** Post the approved proposal to the witness, require the
answer to be a settlement record for that entry (`settles`), deliver it
to the registrar, read again. On `sequence-settled`, read the row from
the witness, catch the registrar up, read again.

**Found.** Build the founding entry, ask custody for every roster key
and the exit key, run the test, print it with the exit line and, with
no exit key, the plain statement of FACT 4. Confirm. Sign with the
proposer's and any `--sign-with` wallet keys. When every roster key
has signed, settle with the witness and deliver; otherwise post the
founding proposal or write it.

**Exit.** Read the group. List the proposals at the tip and show any
other approved one, with the warning of §9.4. Check the replacement is
approved and is a witness-only replacement, and that the wallet holds
the state's exit key. Sign the exit receipt with the clock, no later
than `exp`. Check it with `settles`. Deliver to the registrar and to
the outgoing witness, write it to `--out` if asked, read again, and
print the tip and the bundle path to give the incoming witness's
operator.

**Add a key.** A roster entry that sets the member's seat to its keys
plus the new one (at most 8), signed by the new key (consent, §8.5) and
by the proposer. When the proposer's key is not in the wallet (a
managed key), `--actor KEY` names it and the entry goes to `--out`,
since a registrar takes no submission without the proposer's signature
(profile 5.5 step 4).

## Independence (profile 10.4)

A pure function of a state, the three sets, and nothing else. Members
holding the `policy` rule's role are classed inside / outside /
vouched / unknown; `n` is the rule's need for that roster; the first
row of the table that fits is the result; the exit line is computed
beside it. Contradictions (a key in O or V that is also in H) are
listed. The seven client cases of profile section 11 are tests.
