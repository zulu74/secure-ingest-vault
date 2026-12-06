# ADR 0007: Passkeys (WebAuthn) as the sign-in method

**Status:** accepted

**Context.** Passwords are stolen and replayed. A fingerprint or face is not a secret and cannot
be changed, so the vault must not store or compare biometric data (it would also be POPIA
special personal information). Standards (NIST SP 800-63B-4) allow a biometric only to unlock a
device-held cryptographic key.

**Decision.** Use WebAuthn passkeys. The device keeps a private key and signs a server
challenge only after a local fingerprint, face or PIN check. The vault stores the public key.

* user verification is required at registration, sign-in and step-up;
* signatures are bound to the site's origin and relying-party id (phishing resistance);
* challenges are single-use and expire in 2 minutes; unknown users get the same-looking reply;
* a counter that goes backwards is refused and audited as a possible cloned key;
* new devices are enrolled with an administrator's one-time code (10 minutes, one use);
* failures feed the lockout in ADR 0006;
* the local web page checks Origin on every POST, keeps the token in memory only, sets a strict
  Content-Security-Policy and never caches.

**Trade-offs.** Authenticators that keep the counter at zero (some platform passkeys) cannot
show cloning that way. A synced passkey may live in a cloud account the vault does not control;
require device-bound keys for the highest-risk roles. Only the web page is authenticated so far.
Session tokens are held in memory, so one process serves one deployment.

**Not done.** Revoking a lost device from the web page, recovery codes, attestation checks
(any authenticator is accepted), and hardware-unlocked data keys (PRF).
