# Steer: add-group-service-profile

Decisions on this change that were not the author's to make. The
campaign's record is bead `identikey-core-rd3` in identikey-core.

## DECISION 3 (orchestrator), 2026-12-02

After the second advise (send-back, U1 to U3): amend and send to the
same reader, `astra-arch-review`, a third time. Fix the cause and not
only the three paths: one gate order for every route that can make a
settlement decision or sign, receipt inspection before any early
return, a table in `design.md` with every return point against every
general rule, and one independent literal read. State that a key in
recovery leaves a group only the exit path.

## DECISION 4 (orchestrator), 2026-12-02

After the third advise (send-back, V1). The reader offered two ways to
satisfy V1. The orchestrator decided the requirement: the narrower
inspection boundary, not a two-phase parse.

**The requirement.** A witness inspects a receipt exactly when the
outer container that carries it is well-formed: a body that is a
`Settled` by the closed shape, or a bundle that passes the group
standard's `bundle-encoding` and `bundle-shape` at admission. A body
that is not a well-formed container is refused (`malformed`, or the
bundle refusal) and is evidence of nothing: the witness reads no
receipt out of it and it starts no recovery. Inside a well-formed
`Settled`, the present rule stays: an `op` that fails step 1 of §14 is
still inspected when its entry bytes can be read.

**Why.**

- Rule 11 already says inspection is detection from what a witness is
  shown, and nobody is made to show it anything. It is best-effort by
  nature.
- A party holding a stolen witness key gains nothing by malforming a
  delivery; it can simply not send one. A relay that suppresses
  evidence can drop it. So refusing to read malformed bodies loses no
  detection against an adversary, and honest clients built from the
  crate send well-formed bodies.
- One strict boundary (does the container decode by its closed shape)
  is a single test that four implementers will write the same way. A
  lenient pre-parse of untrusted bytes is a second parser with its own
  edge cases.
- It is compatible to widen later: a witness that inspects more is
  stricter, and no client depends on the difference.

**Also decided.** Amend and send to the same reader a fourth time,
with no subagent. If the fourth read sends it back, the author returns
with the review and does not amend.

Author's note on scope: the bundle test is written as step 1 of the
bundle steps of §14, which also includes the cap (`bundle-too-large`).
A bundle over the cap is not decoded, so it cannot be inspected
either.
