# ADR 0006: Sessions, idle timeout and step-up before sensitive actions

**Status:** accepted (identity core only; see Consequences)

**Context.** A stolen password, or a laptop left unlocked, should not be enough to read payroll.
Biometrics help but cannot be the whole answer: a fingerprint is not a secret and cannot be
reset (NIST SP 800-63B-4 allows it only as an activation factor for a device-held key).

**Decision.** Add a policy enforcement point (`SecureOps`) in front of the sensitive actions
(`read`, `release`, `shred`) and a session manager (`SessionManager`) behind it:

* a session ends after 120 s idle (default) or 12 h absolute, whichever comes first;
* each sensitive action needs a verification newer than 60 s (step-up);
* five failures lock the account, with delays doubling from 30 s up to 15 min;
* one session per person; a new login replaces the old one; sessions can be revoked;
* roles (`reader`, `reviewer`, `admin`) come from a directory file; only readers reach the gate;
* the four-eyes rule uses the identity the session proves, not a typed name;
* only a hash of the session token is kept; every event is written to the audit chain.

The verifier is a plug-in: it returns `AuthResult(user_id, user_verified)`. The planned
verifier is WebAuthn (passkey, with the device's fingerprint or face check).

**Consequences.** This is the policy layer only. No verifier exists yet, so the command line
still trusts the names it is given. Tokens live in process memory; a multi-process deployment
needs a shared session store. Timeouts are enforced when a request arrives, not by a timer.
