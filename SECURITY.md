# Security notes

This is a reference harness with tier H evidence (one author, plus rule patterns from Axora AgentGuard, see THIRD_PARTY.md). It has not had an outside security review.

**Reporting a problem.** Open an issue on the GitHub repository, or contact the author through the GitHub profile. Do not put real secrets in an issue.

**What the web server does.** Binds 127.0.0.1 by default. The hosted launcher (render_start.py) binds 0.0.0.0 only on request and accepts only the host names it is told about. It has no login. Write endpoints check an `X-OVG` header, the Host header and a per-client rate limit (DEV-DEFAULT 60 per minute). Responses carry CSP, frame deny, nosniff, no-referrer, Permissions-Policy and Cross-Origin policies, and HSTS when hosted. Errors do not return stack traces. A response that contains a registered secret value is replaced by an error.

**Known limits.** No authentication. The hosted demo can be frozen by anyone with the link. The rate limit is per address and weak behind a proxy. The injection scanner is rules plus a small trained model. On a public source it never saw, the model flagged about 63% of attacks and about 8% of harmless prompts (docs/model/MODEL_CARD.md), so it misses many attacks; the signed contract does not depend on it. Weights are pinned by SHA-256 and a changed file makes the scan refuse. Dependencies are not audited here: `pip-audit` has not been run (NOT RUN).

**Secrets.** None are in the repo. Runtime keys live in the state folder, which .gitignore excludes.
