# steer add-group-verifier

**When.** 2026-11-28
**Depth.** standard

The author's rulings A1 to A10 are in `design.md`. This file records
what the user said about them.

## Decided

- 2026-11-29, user, on A1: "yeah write the retirement rule." The
  standard gets the key-retirement rule the author proposed on
  2026-11-28: once a verifier has verified the entry that replaces a
  key, that key proves nothing new to it at any sequence. Written as
  ruling R1 in `design.md`. This supersedes "Not accepted as written"
  below, which is kept as the record of the objection.
- 2026-11-29, user, on the roles limit: "i was thinking max 64 roles
  per user", with the limit there only against memory exhaustion, and
  "a high limit should be okay and should never limit even a large /
  long-lived group." So 64 roles per member, and no separate limit per
  group. This corrects the author's reading of 2026-11-28 below.
  Ruling R2.
- 2026-11-29, user: the limit of 1,024 standing grants is fine for the
  planned use, and is to be raised if use needs more.
- 2026-11-29, user: the halt ("breach") method is future work. Filed
  as a bead and in `docs/member-held-authority.md`.
- 2026-11-29, user, on words: a guild is a group with an identity, and
  the meaning is still taking shape. Until there is a technical
  difference the word is for screens.

- 2026-11-28, user, on A3: the roles limit is too low. "More than 16
  roles - maybe 64. That's per group." Taken by the author as: a group
  has at most 64 distinct roles, and there is no separate limit per
  member. Not yet written into the standard. The author's reading of
  "per group" is to be confirmed.
- 2026-11-28, user: a grant that briefly outlives its revocation is
  acceptable (the bounded-staleness rule). A short list for instant
  revocation of sensitive operations is wanted later.

## Not accepted as written

- A1. The user does not accept that replacing a key leaves the old key
  with power over the sequences where it was valid. In the user's
  words: "If a key is leaked or lost, we need the ability to lock a key
  out and change a group's control. This is really important." The
  user asked whether rotation can remove an old key's authority even
  over the past, and offered a fallback: a standard method that works
  as written, and a breach method that locks everything down. The
  author's answer and proposal are in chat on 2026-11-28 and are not
  decided. Until this is decided the change does not fold.

## Still open

- Nothing in this change. A2 (the stored tip) was explained again and
  the user confirmed it on 2026-11-30: "yes, confirming all those
  recs." The verifier's stored record holds the sequence and hash of
  the last settled entry it has verified, and a log without that entry
  is refused.
- For later, not this change: an abort that works like a delayed send
  (the witness holds its receipt for a time, or a revocation window in
  which the signers who approved an entry can withdraw it).
