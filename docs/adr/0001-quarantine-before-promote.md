# ADR 0001: Quarantine everything before it reaches the main system

**Status:** accepted

**Context.** Files from staff and partner systems are the easiest way to deliver malware, formula
injection or an accidental data leak into a trusted system.

**Decision.** Every file enters an isolated quarantine stage. It is promoted only after inspection
and a successful backup. Failed or suspicious files never reach the main system; they are sealed
for forensics or held for a second person.

**Consequences.** Adds a step and some latency per file (seconds, not days). The pipeline needs
a clear outcome for every file (promoted, held, rejected), which makes behaviour easy to test and
to audit. A blanket multi-day delay was rejected: it blocks legitimate work without stopping an
attack that waits.
