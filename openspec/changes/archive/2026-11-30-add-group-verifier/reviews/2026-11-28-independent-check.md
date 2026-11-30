# Independent byte-level check of the group-v1 vectors

> **CHECKER:** an Opus subagent working from the standard's text, without reading the crate. 2026-11-28, script at `docs/standards/vectors/check_group_v1.py` (`b93bf3b`).

The script is committed and pushed as `b93bf3b`, and `git status -sb` shows `## main...origin/main`. Working only from the standard, it matches every byte-level value in all 74 files (237 cases, 259 steps) with 0 failures. It found three gaps in the standard and one vector that carries two faults. No expected verdict contradicts the text, though one case sits awkwardly against §9.2. The 15 cases left unchecked all hinge on quorum counting or on choosing between siblings, which you said not to build.

**Run it**
```
python3 -m venv <scratch>/venv && <scratch>/venv/bin/pip install cryptography blake3
<scratch>/venv/bin/python docs/standards/vectors/check_group_v1.py [-v] [file.json ...]
```
It exits 1 if any check fails, and runs in about 2 seconds. `-v` lists every check. I confirmed it fails when a vector is altered: a wrong state digest, a flipped byte in a bundle and a wrong reason each produced a failure.

**What was checked** (counts are individual checks across the 74 files)

| Check | Section | Files | Pass | Fail | Not checked |
|---|---|---|---|---|---|
| Seed keys match the listed public keys | §17 | 74 | 74 | 0 | 0 |
| Bundle / stored record are canonical CBOR | §13, §17 | 74 / 12 | 259 / 22 | 0 | 0 |
| XID from the founding entry | §3 | 73 | 238 | 0 | 0 |
| Signed entry rebuilt from its parts equals the bytes given (core map, entry bytes, assertion layout, assertion digests, wire order) | §4.1–4.3 | 73 | 572 | 0 | 0 |
| Every signature verifies, strict, over `sign_digest` | §2.1, §4.4 | 73 | 585 | 0 | 0 |
| Chain linkage (sequence and parent hash) | §4, §14 step 2 | 51 | 334 | 0 | 0 |
| Body shape rules | §5.2 | 73 | 572 | 0 | 0 |
| Replayed state digest equals the body's `state`, every entry | §5.1, §6 | 73 | 585 | 0 | 0 |
| Receipt / exit receipt transcript and signature, expiry, exit admissibility | §9, §9.4 | 73 | 571 | 0 | 1 |
| Head transcript, signature, entry match, future time, nonce | §10 | 22 | 46 | 0 | 0 |
| Grant digest, shape, standing, time window | §11 | 9 | 10 | 0 | 9 |
| Every `intermediate` value (36 names, 55 values) | §17 | 10 | 55 | 0 | 0 |
| Expected seq, `entry_hash`, `state_digest`, head fields, predecessor digests | §17 | 55 | 165 | 0 | 0 |
| The case's named fault is found at the named seq | various | 56 | 171 | 0 | 15 |
| Rivals | §13 | 5 | 7 | 0 | 1 |

What the "not checked" rows are:
- **The 15 named faults:**
  - `rule-not-met` (9 cases) and `rule-absent` (1) need quorum counting.
  - `guard-not-met` (3) needs the role and key guard of §8.3.
  - `unreadable-not-approved` (2) needs §15 check 3, which is also quorum counting.
  - `sibling-settled` (1) needs sibling selection.
- **Grant (9):** the `group-conflict` and `group-unsupported` refusals.
- **Rival (1):** one in `receipt-invalid-entry` that only quorum would reject.
- **Receipt (1):** an unsettled entry in a head-rollback case.

**Failures:** none.

**Replay stretch:** complete for every chain the checker reads. It replays all five kinds, the §6 reducer rejections, the §7 key rules, the §8.4 lockout guard and the §5.4 limits. The computed digest matched the body's `state` at all 585 entries checked, and matched the expected `state_digest` (and the predecessor digest for pending, conflict and unsupported cases) everywhere. Of the 9 reducer rejections in §6 and all 21 shape-rule cases, the checker found the named fault for every one. So replay has not drifted.

**Gaps in the standard**
1. **§4.3, an entry with no signatures.** The layout is `array of 1 + n` and never says what n = 0 looks like. My first version flagged the case as an encoding error. I then looked at the vector: it uses the bare entry bytes (`D8C8 D8C9` and the core map). I now treat that as `entry-unsigned`.
2. **§17, reason names.** Reasons, causes and grant refusals are "the stable strings of the crate", and the standard never lists them. A second implementation can only learn them from the vectors or the crate. I named my faults after the strings in the vectors, so on that point I did read the vectors.
3. **Exit receipt on the founding entry, cause name.** My first version said `exit-absent`, a name the standard never defines. After seeing the vector I changed it to `exit-not-admissible`. That is a fair reading of §9.4 ("admissible on one kind of entry only"), but the standard does not settle it, and I changed it after looking.
4. **§15 check 1, the sequence of an unreadable entry.** The receipt transcript needs a seq, but the verifier "does not interpret the rest of the body". I used the parent's seq plus one. This is my reading, not stated, and it matched every case.
5. **§13, a rival with no chain entry at its sequence.** The standard does not say what happens to one. The vector ignores it; its note says "gap 18". See also the §9.2 point below.
6. **The vector format.** Plain intermediate names (`core_map`, `sign_digest`, `signed_entry`, `state_bytes`) do not say which entry they belong to. I assumed the last entry, and all matched. `key_N` values are the dCBOR-encoded key (`5820…`), which I learned from the vector.
7. **A negative `k`.** It breaks both §5.2 ("integers are unsigned") and §5.3 (not a number). My code gives `threshold-form` from reading §5.3, and the vector agrees. The text allows either name.

**Vector observations** (§17 says the order of checks is not fixed, so each case should carry one fault):
- **`limits.json`, "entry over 65,536 bytes":** the body is also malformed. It is a 66,000-byte string, not a delegate body map. A verifier that checks shape before size answers `shape-type` instead of `entry-too-large`.
- **`signed-entry-bytes.json`, "an assertion repeated":** it supplies 3 keys for 4 signatures.
- **`signed-entry-bytes.json`, "assertions out of order":** the keys are listed in ascending-digest order, not the order of the bytes, so pairing them with the signatures as written fails twice. A verifier that checks signatures before byte form answers `signature-invalid`.

**Expected verdicts:** none looks wrong under the text. One sits awkwardly: `rival-ignored.json`, "a rival past the end of the chain". The rival is a valid, settled successor at seq 2, yet the case accepts at seq 1. §9.2 says a verifier given a chain and its extension "uses the longer". §13 does not decide it.

**Other document problems noticed, not changed:**
- The header of `identikey-group-v1.md` still says "fixtures not filled" and "No verifier crate exists yet". §17 says every slot is filled by the crate.
- `dcbor-determinism.md` §6 says to reject any tag other than 200, 201 and 1, but group-v1 cites it and uses tags 40020 and 40000. Its worked example also has wrong hex (`7479706500` for "type").

**Ed25519 compared with §2.1:** the checker is as strict as the profile.
- It decodes the key and R to RFC 8032 §5.1.3 and re-encodes them to the same 32 bytes. That rejects a `y` at or above the field prime and a zero `x` with the sign bit set.
- It rejects a key or R of small order, and an S not below L.
- Only then does it call `cryptography` (OpenSSL), which compares R as bytes with no cofactor multiplication.
- On its own the library is looser: it loads a non-canonical key (`y = p + 3`) and does not check small order. It does reject S + L.
- I tested every strict branch with made-up inputs: S + L, R as the identity, the identity and order-2 keys, `y = p + 3`, and a zero `x` with the sign bit.
- The checker does not check that a key lies in the prime-order subgroup; §2.1 does not ask for that either.

**Excluded directories:** I did not open anything under `crates/identikey-group/`, `crates/identikey-log/`, `openspec/changes/add-group-verifier/` or `docs/spikes/`. I read only the standard, `dcbor-determinism.md`, the vector files and their JSON notes. Two of those notes mention the author's "gap 18" and "gap 22", which I saw only as text inside the vectors.

The commit adds only `/Users/dukejones/work/IdentiKey/identikey-protocol/docs/standards/vectors/check_group_v1.py`. The virtual environment is in the scratchpad outside the repository, and I deleted the `__pycache__` my test runs created.
