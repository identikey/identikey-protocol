# Tasks

- [x] Advise by `astra-arch-review`, the reader of record, on the contract: `proposal.md`, `design.md`, the delta, and the draft standard `draft/identikey-group-service-v1.md`. Accept is required before the standard is written into `docs/standards/`.
- [x] First advise at `d8b2dcf` by `astra-arch-review`: send-back, seven required changes (`reviews/2026-12-02-advise-astra.md`). Deferring filled vector files was accepted (ruling g).
- [x] T1 (advise 2026-12-02, availability / trust boundary): protect a witness that is new to a group from a historical rival delivered while it holds only a prefix. Draft sections 6.3, 6.6, 9.
- [x] T2 (advise 2026-12-02, protocol-semantic mismatch): an unreadable entry is never a settled entry or a tip; keep accepting evidence against readable ancestors after one. Draft sections 3, 5.2, 6.2, 6.6.
- [x] T3 (advise 2026-12-02, durability): the reservation lifecycle. What a row is before its receipt exists, the atomic boundary, and what `settle`, `head`, `entries`, and the read route do around it. Draft sections 6.2 to 6.7, 7.
- [x] T4 (advise 2026-12-02, recovery): a receipt under the witness's own key that its register lacks puts the witness into recovery. Draft sections 6.6, 6.9.
- [x] T5 (advise 2026-12-02, interoperability): the merge example cannot work, because every submitted entry needs the proposer's signature. Draft sections 5.5, 5.7, 8.1, 11.
- [x] T6 (advise 2026-12-02, completeness): founding delivery on an empty chain, statuses of a delivery to a witness, and catch-up of a registrar several entries behind. Draft sections 5.8, 6.6, 8.2.
- [x] T7 (advise 2026-12-02, safety claim): `independent` only on the tester's own keys; another member's word is a separate result; knowledge that the operator holds a key is kept. Draft sections 10.3, 10.4, design F14.
- Each of T1 to T7 is written into the draft; `design.md`, "After the first advise", says where. Whether they are resolved is the reader's to say.
- [x] Second advise at `809af7c` by `astra-arch-review`: send-back, three required changes (`reviews/2026-12-02-advise-astra-2.md`). T1, T2, T3, T6, T7 resolved. T4 and T5 partly resolved. The first review's rulings stand.
- [x] U1 (advise 2026-12-02, recovery / signing safety; repeats T4): a founding entry skips the recovery check in the settle steps, so a key in recovery could take on a new group. Draft sections 6.5 steps 2 and 4, 6.10.
- [x] U2 (advise 2026-12-02, recovery detection; repeats T4): a delivered entry the chain already has answers `known` before an own-key receipt on it is examined. Also what admission does with unexplained own-key receipts. Draft section 6.7 step 3 and last paragraph, 6.3.
- [x] U3 (advise 2026-12-02, HTTP interoperability; repeats T5): a non-founding proposal submitted again after it settled gets `parent-not-tip` from step 2, where 8.1 and the case promise 200 `settled`. Draft section 5.5 step 2, 8.1, 11.
- U1 to U3 are written into the draft with one gate order for every witness route (draft 6.4). `design.md`, "After the second advise", has every return point against every general rule, and what one independent literal read found. Whether they are resolved is the reader's to say.
- [x] Fresh advise after preparation — accepted `5fee3132c5ecf5a27955d7b2ad358caa160967bc` by `astra-arch-review` (`reviews/2026-12-02-advise-astra-4.md`).
- [x] Write `docs/standards/identikey-group-service-v1.md` from the accepted draft, and remove the draft copy from this change.
- [x] Add the standard's row to `docs/standards/README.md`.
- [x] Check the written standard against `identikey-group-v1.md`: every section it cites exists and says what the profile says it says, every §17.1 name it uses is spelled as §17.1 spells it, and every internal reference points at the section it means.

Out of scope, not owed here:

- Everything under "Out of scope" in `proposal.md`.
- Folding and archiving this change. The orchestrator does that.

- [x] Record of the third advise: `reviews/2026-12-02-advise-astra-3.md`, send-back at `b2dbbec` by `astra-arch-review`. U1 to U3 resolved; one required change.
- [x] V1 (third advise, change 1): sections 6.3, 6.4 rule 11 and G1/G2, 6.7 step 1 and closing paragraph, 9, 11. Satisfied by the reader's second option, as the orchestrator decided (campaign DECISION 4, `steer.md`): a witness inspects a receipt exactly when its container is well-formed, and a malformed container is refused, read for no receipt, and starts no recovery. `design.md`, "After the third advise", has every return that comes before inspection. Whether it is resolved is the reader's to say.
- The cross-check was run by script and by reading: every § cited is a heading of `identikey-group-v1.md`, every internal section reference is a heading of the standard, and every hyphenated code name is a §17.1 name, an error of section 7, a conformance case, or one of `witness-v1`, `on-word`, `not-shown`. One citation was made exact (`design.md`, "After the fourth advise").
