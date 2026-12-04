# Engineering rules (binding for this repository)

1. No real API keys, credentials, customer documents or private data. Canary secrets and synthetic documents only.
2. No network calls anywhere except the HTTP executor, its sinks and the channel adapters. No telemetry.
3. Security-critical paths use no dynamic evaluation (no eval, no exec, no runtime import by string), no pickle.
4. All hash and signature inputs are CE-1 bytes with their domain tag. Never hash a repr or a JSON rendering.
5. Reject, do not repair. A parser never guesses.
6. Fail closed. An error in a trusted input is a refusal for consequential effects.
7. No automatic retry after an UNKNOWN external effect.
8. No fake witness outputs. No fabricated test results. A test that did not run is NOT RUN.
9. Tests are never deleted to make the suite pass. New tests may be added.
10. The dashboard and CLI display; they never authorise.
11. Commits are authored only as Nitish Prabagaran (NITISH-027) <nitishprabagaran07@gmail.com>. No co-author lines. The repository is local only: no push, no hosting, no signups.
12. Product dependencies: the cryptography package only. A new dependency needs a written reason in the technology decision record.
