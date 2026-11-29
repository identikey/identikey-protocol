# Tasks

- [x] Stage 1, bytes and replay. Keys (§2), identifier (§3), entry bytes and signature attribution (§4), bodies, state, shape rules and limits (§5), replay (§6), roster (§7), and `quorum-v1` with its guards, acceptance and founding (§8). Builders for entries. Unit tests. The crate builds for `wasm32-unknown-unknown`.
- [x] Stage 2, settlement and verdicts. Receipts, freeze and exit (§9), head (§10), grants (§11), proposals (§12), bundle (§13), the verifier and its stored record (§14), unreadable entries (§15). Builders for receipts, heads, grants and bundles.
- [x] Fill every slot of §17 as a vector file under `docs/standards/vectors/group-v1/`, written by a generator in the crate from fixed seeds. A test loads every file and checks every case. A test regenerates the files and compares bytes.
- [x] Prove the entry bytes against `identikey-log`: an entry built by this crate is byte-identical to the op that `identikey-log` encodes and signs, for the same content and keys.
- [ ] Independent check of the byte-level vectors, written from the standard's text alone by an agent that has not read the crate. Every mismatch is settled as a crate bug, a vector bug, or a gap in the standard.
- [x] Update the standard: §17 (slots filled, file format, path) and §18 (verifier crate removed from the list). Add the crate to the README's crate list if there is one.
- [ ] Independent review of the crate against the standard, by a reader who did not write it. Findings fixed or recorded.
- [ ] Every gap found in the standard is listed in `design.md` under "Gaps found". A gap that changes what the standard requires is amended as its own commit and gets a fresh advise by `astra-arch-review` before this change folds.
- [ ] Amend the standard for rulings A1 to A10 in `design.md`. The author's proposal. The gaps box above closes with this.
- [ ] Fresh advise after preparation
- [ ] Bring the crate, the vectors, and the checker into line with the amended standard: rulings A2 to A9 and B1 to B4.
- [ ] ASK: the user confirms A1 (what replaced keys can still do, stated and not mitigated in v1), A2 (the stored record gains the tip), and A3 (16 roles per member, 1,024 standing grants, nesting 16).

Out of scope, not owed here:

- Everything under "Out of scope" in `proposal.md`.
- Vectors for a mechanism v1 does not accept, beyond the rejection cases §17 names.
