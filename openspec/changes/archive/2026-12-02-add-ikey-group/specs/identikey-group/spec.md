## ADDED Requirements

### Requirement: ikey group is a client of the service profile that keeps the verifier's record
The `ikey` binary SHALL have a `group` command family that is a client
of `docs/standards/identikey-group-service-v1.md`. It SHALL found a
group with a rule the person states and with no default rule; show and
verify a group; propose `group.roster`, `group.policy`,
`group.delegate`, and `group.revoke` entries; approve a proposal with
a key from the person's wallet; add a self-held key to a seat with an
entry that the added key signs; settle an approved entry; fire an exit
with an exit key from the wallet; and run the independence test of
the profile's section 10.4. It SHALL believe nothing a service says
that its own `identikey-group` verifier does not accept. It SHALL keep
the verifier's stored record per group durably, give it to the
verifier on every read, store the record the verifier returns before
acting on the verdict, and refuse a log that lacks the stored tip. A
newcomer MAY start from a tip the person supplies. It SHALL never sign
a digest a server gave it: it decodes the entry, checks it against the
state at a tip it has verified, and computes `sign_digest` itself. It
SHALL keep the three key sets of section 10.4 per operator, add to the
held set from custody answers and never remove from it except by the
person's explicit act, and put a key in the person's outside set only
on the person's statement about a key in their own wallet. It SHALL
treat `on-word` and `not-shown` as it treats `dependent`, say whose
word each vouched seat rests on, and state the exit line. At founding
it SHALL run the test before anyone signs and SHALL say plainly when a
group names no exit key that the group then depends on its witness to
leave its witness, and cannot leave at all while that witness is in
recovery.

#### Scenario: Found, propose, approve, add a key, and exit against a profile server
- GIVEN an in-process registrar and witness that speak the profile, and a wallet with an owner key, a second owner key, a self-held key, and an exit key
- WHEN the person founds a group with a stated rule, proposes and approves roster, policy, grant, and revoke entries, adds the self-held key to a seat, and fires an exit to a new witness key
- THEN each entry settles, the registrar serves the chain, and `ikey group verify` accepts it with the new witness in the state

#### Scenario: A log without the stored tip is refused
- GIVEN a client that has verified a group to sequence 3 and stored the tip
- WHEN a registrar serves the group's log only to sequence 2
- THEN the verifier's refusal is `tip-rollback`, the stored record is unchanged, and the client delivers the entries of the bundle it kept

#### Scenario: The operator holds a key the rule needs
- GIVEN a sole owner under `policy` `1 of owner` whose only key the witness's operator reports as held
- WHEN the person runs the independence test
- THEN the result is `dependent`, and tooling does not show a pass

#### Scenario: A self-held key makes a sole owner independent
- GIVEN the same owner adds a key made in their own wallet to their seat and states that it is outside the operator's hands
- WHEN the person runs the independence test
- THEN the result is `independent`, whatever the operator reports about the managed key

#### Scenario: Founding with no exit key says what the group depends on
- GIVEN a founding with `--no-exit`
- WHEN the founding command prints the independence result
- THEN it says the exit line is `none`, that the group depends on its witness to leave its witness, and that a witness in recovery strands it
