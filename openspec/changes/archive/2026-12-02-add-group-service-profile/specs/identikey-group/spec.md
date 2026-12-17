## ADDED Requirements

### Requirement: A service profile says how a client reaches a registrar and a witness
The standards SHALL include a service profile,
`docs/standards/identikey-group-service-v1.md`, that says how a client
talks to a group's registrar and to its witness over HTTP. The profile
SHALL name every route, its method, its request and response bodies,
and how a group XID, an entry hash, and a sequence appear in a URL. It
SHALL give every refusal a name a client can act on without reading
prose, and SHALL carry the group standard's own name for the failing
rule where a refusal comes from the verifier's check. It SHALL say
what each route does when a request is repeated and when two requests
race. It SHALL state the witness's operating rules as requirements on
a witness: a durable record of the one entry it settles at a sequence
of a group, written before it signs; what it checks before it settles;
what it refuses; and what it does once it has been replaced. It SHALL
state that a registrar is trusted for nothing a verifier checks, that
a registrar checks an entry before it stores it, and that a registrar
keeps and serves rivals. It SHALL say what an operator states about
the keys it holds, and SHALL define the independence test so that no
statement by an operator can make a group appear independent of that
operator. The profile SHALL carry the payloads of
`identikey-group-v1.md` unchanged and SHALL change no rule of it.

#### Scenario: A client and a server are written from the profile alone
- GIVEN one implementer who writes a client and another who writes a registrar and a witness, each from the profile and the group standard
- WHEN the client founds a group, collects signatures on a proposal, has it settled, and reads the log back with a head that answers its nonce
- THEN every request the client sends is one the servers accept, and the client's verifier accepts the bundle it reads

#### Scenario: A witness does not sign twice at a sequence
- GIVEN a witness that has written its record for an entry at a sequence and has not yet answered
- WHEN it is restarted and is asked to settle a different approved entry at that sequence
- THEN it refuses with the name the profile gives, and names the entry it holds there

#### Scenario: An operator that under-reports does not pass the independence test
- GIVEN a group whose owners' keys are all held by the witness's operator
- WHEN the operator states that it holds none of them, and the person running the test holds no key outside the operator
- THEN the result is not `independent`

#### Scenario: The group standard is unchanged
- GIVEN the profile as written
- WHEN a verifier of `identikey-group-v1.md` is given a bundle a registrar serves under the profile
- THEN it applies the rules of `identikey-group-v1.md` and no other
