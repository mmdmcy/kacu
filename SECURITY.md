# Security

KACU encrypts files with a password. Its design and limits are in the
README, under "What it protects, and what not". KACU has had no independent
audit. It is written in Go with the standard library only, so it pulls in no
dependency of its own to update.

## Reporting a flaw

Please report a security flaw privately, not in a public issue. Use GitHub's
"Report a vulnerability" button on this repository's Security tab. Include the
KACU version (`kacu version`), the system, and the steps that show the flaw.
Expect an answer within two weeks. A fix is released before the flaw is made
public.

## Supported versions

Only the newest release gets fixes.
