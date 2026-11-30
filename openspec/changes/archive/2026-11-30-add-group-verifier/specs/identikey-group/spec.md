## ADDED Requirements

### Requirement: Filled vectors define conformance
The standard SHALL publish filled test vectors for every slot named in
its test-vector section, under `docs/standards/vectors/group-v1/`. Each
case SHALL carry every input the verifier takes (the group XID, the
bundle bytes, the stored record if any, the time, and the nonce and the
grant body where the case uses them) and the expected result (the
verdict, the reason where the verdict is a rejection, the state digest
where a state is reported, and the record the verifier stores
afterwards). A verifier that claims conformance SHALL give the expected
result for every case. The byte-level cases (identifier, entry hash,
sign digest, signed entry bytes, state digest, grant digest, receipt
and head transcripts) SHALL also carry the intermediate values, so that
an implementation can find where it diverges. The vectors SHALL be
reproducible from fixed seeds.

#### Scenario: A second implementation checks itself
- GIVEN an implementation written from the standard's text
- WHEN it runs every case in `docs/standards/vectors/group-v1/`
- THEN each case gives the expected verdict, state digest, and stored record

#### Scenario: A byte-level divergence is located
- GIVEN an implementation that computes a different entry hash for the `sign-digest` case
- WHEN it compares its intermediate values with the case's
- THEN the first differing value names the step where it diverges

#### Scenario: The vectors are reproducible
- GIVEN the generator and its fixed seeds
- WHEN the vectors are generated again
- THEN every file is byte-identical to the published one
