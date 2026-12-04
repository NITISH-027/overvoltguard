# Phase 10 summary (as of the M6 commit)

Every PASS is a same-process logic result on a DEV-key, tier H build. None is an isolation result. Appendix IDs and non-appendix IDs (X-*) are both in the register; X-* are not appendix tests.

| Group | PASS | FAIL | NOT RUN |
|---|---|---|---|
| T-ENC | 4 | 0 | 0 |
| T-CAN | 11 | 0 | 3 |
| T-CTR | 16 | 0 | 0 |
| T-AUTH | 10 | 0 | 0 |
| T-TOK | 14 | 0 | 4 |
| T-LIN | 3 | 0 | 5 |
| T-DEC | 4 | 0 | 2 |
| T-EXE | 41 | 0 | 13 |
| T-LBL | 12 | 0 | 0 |
| T-CHN | 18 | 0 | 0 |
| T-ATT | 3 | 0 | 0 |
| T-WIT | 12 | 0 | 0 |
| T-TWIN | 6 | 0 | 0 |
| X-VER | 9 | 0 | 0 |
| T-EXIT | 3 | 0 | 7 |
| T-SCN | 0 | 0 | 24 |
| X-HRN | 9 | 0 | 0 |
| X-SC | 9 | 0 | 0 |
| X-PNL | 15 | 0 | 0 |
| X-CLI | 9 | 0 | 0 |
| T-PNL | 0 | 0 | 14 |
| TOTAL | 208 | 0 | 72 |

Unit test suite: 230 tests, all OK on native Linux x86_64 and, as reported by the user, on WSL2 Ubuntu 22.04 (230 tests, OK, 22.852s; user-supplied, unit suite only, no isolation claim).

## Not done
- M7 conditionals (CC6, CC7, CC8): not exposed. No gate has passed and none can in a single process.
- Ledger, G4 registry, G6 pinning, management path (T-MGT): not built.
- No mediated agent environment, no network tap, no off-host source or anchor. T-SCN and T-EXIT mediated halves are NOT RUN.
- CLI: six operations not built. It does not meet 'no signing key' or 'every operation writes a chain record' (D-24).
- Scene 1 read event is UNVERIFIED (D-23).

## Needs the owner
- O-1 to O-3 experiment results and thresholds (P-n, P-L, P-theta, P-ANCHOR are unset).
- O-4 off-host operator, O-5 second custodian, O-8 matrix file or reviewer.
- An independent person for class I tests: T-EXIT-08, T-PNL pixel review, held-out encoding, judge run.
- Run the full suite on WSL2 and send the output.
