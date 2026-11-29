# steer add-group-verifier

**When.** 2026-11-28
**Depth.** standard

The author's rulings A1 to A10 are in `design.md`. This file records
what the user said about them.

## Decided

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

- A2 (the stored tip) and the limit of 1,024 standing grants: no word
  yet.
- For later, not this change: an abort that works like a delayed send
  (the witness holds its receipt for a time, or a revocation window in
  which the signers who approved an entry can withdraw it).
