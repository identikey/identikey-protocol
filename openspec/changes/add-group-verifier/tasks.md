# Tasks

- [x] Stage 1, bytes and replay. Keys (§2), identifier (§3), entry bytes and signature attribution (§4), bodies, state, shape rules and limits (§5), replay (§6), roster (§7), and `quorum-v1` with its guards, acceptance and founding (§8). Builders for entries. Unit tests. The crate builds for `wasm32-unknown-unknown`.
- [x] Stage 2, settlement and verdicts. Receipts, freeze and exit (§9), head (§10), grants (§11), proposals (§12), bundle (§13), the verifier and its stored record (§14), unreadable entries (§15). Builders for receipts, heads, grants and bundles.
- [x] Fill every slot of §17 as a vector file under `docs/standards/vectors/group-v1/`, written by a generator in the crate from fixed seeds. A test loads every file and checks every case. A test regenerates the files and compares bytes.
- [x] Prove the entry bytes against `identikey-log`: an entry built by this crate is byte-identical to the op that `identikey-log` encodes and signs, for the same content and keys.
- [x] Independent check of the byte-level vectors, written from the standard's text alone by an agent that has not read the crate. Every mismatch is settled as a crate bug, a vector bug, or a gap in the standard. Done: `docs/standards/vectors/check_group_v1.py` (`0f1a4bc`) passes all 83 files with no failure. Nineteen steps are not checked because they turn on quorum counting, which the checker does not implement. Its one disagreement with a vector and its gaps in the text were settled in the standard at `1dec1d3`.
- [x] Update the standard: §17 (slots filled, file format, path) and §18 (verifier crate removed from the list). Add the crate to the README's crate list if there is one.
- [x] Independent review of the crate against the standard, by a reader who did not write it. Findings fixed or recorded. Done 2026-11-28: `reviews/2026-11-28-code-review.md`. Rulings in `design.md`; findings F2 to F7 fixed in `b94f4c9`, F1 stated in the standard.
- [x] Every gap found in the standard is listed in `design.md` under "Gaps found". A gap that changes what the standard requires is amended as its own commit and gets a fresh advise by `astra-arch-review` before this change folds. Thirty gaps, ruled in `design.md` "Rulings", amended in `f2e361f`, `b3f8892`, `12dbfef`, `eaff0e7`.
- [x] Amend the standard for rulings A1 to A10 in `design.md`. The author's proposal. The gaps box above closes with this. Done, with J1 from the first advise as §14.1.
- [x] Fresh advise after preparation Accepted at `5e8f095` by `astra-arch-review`, the reader of record, with no required changes (`reviews/2026-11-28-advise-astra-2.md`), after the fallback reader's L1 (the step 2 rule for `group` and `seq`) was written in. Before that, accepted at `1dec1d3` by the same reader (`reviews/2026-11-28-advise-astra.md`). Before that, accepted at `eaff0e7` by `grok-arch-review` (`reviews/2026-11-28-advise-grok-2.md`), after one send-back (J1). The usual reader, `astra-arch-review`, hit a usage limit mid-read and the workflow's fallback reader took over; its unfinished file is not a verdict and is not kept. The conductor ticked this line from the reader's written accept, because the reader was told not to edit this file while another agent had uncommitted work in the tree.
- [x] Bring the crate, the vectors, and the checker into line with the amended standard: rulings A2 to A9 and B1 to B4.
- [x] Amend the standard for rulings R1 (key retirement) and R2 (64 roles per member) in `design.md`, decided by the user on 2026-11-29.
- [ ] Bring the crate, the vectors, and the checker into line with R1 and R2.
- [ ] Fresh advise after preparation, on the standard as amended for R1 and R2, with the crate and the vectors.
- [ ] ASK: the user confirms A2 (the stored record gains the tip). Decided already: A1 is replaced by R1, the roles limit is 64 per member (R2), and 1,024 standing grants stands (`steer.md`). Nesting 16 has had no objection.

Out of scope, not owed here:

- Everything under "Out of scope" in `proposal.md`.
- Vectors for a mechanism v1 does not accept, beyond the rejection cases §17 names.
