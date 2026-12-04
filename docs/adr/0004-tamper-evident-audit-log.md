# ADR 0004: HMAC-chained audit log

**Status:** accepted

**Decision.** Each audit entry is MAC'd (HMAC-SHA-256) over its content and the previous entry's
MAC. Verification walks the chain.

**Why.** Editing, deleting from the middle, or reordering is detected, and without the key an
attacker cannot recompute a valid chain. Plain hashes would let an attacker with write access
recompute everything.

**Limits.** Removing entries from the end is only detected against an externally stored head and
count. Anyone with the key can rewrite history, so production use needs the key in a KMS and the
head anchored in an external append-only system. The log holds codes, hashes and counts, never
file contents.
