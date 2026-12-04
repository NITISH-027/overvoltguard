# Implementation register

Status values: NOT STARTED, IN DEVELOPMENT, IMPLEMENTED, UNIT TESTED, INTEGRATION TESTED, ADVERSARIALLY TESTED, INDEPENDENTLY VALIDATED, BLOCKED (decision).
A component is never described as secure because its dashboard works or its tests are written. Independent validation needs a person or infrastructure that is not the implementer.

| Component | Spec IDs | Status | Test IDs | Notes |
|---|---|---|---|---|
| CE-1 encoding | CE-1-1 to CE-1-6 | UNIT TESTED | T-ENC-01 to 04 | |
| G3b canonicaliser | part 1 | UNIT TESTED | T-CAN-01 to 14 | four grammars. T-CAN-01, 08, 13 NOT RUN. Class H and I open (single author) |
| G2v contract and signing | part 2 | UNIT TESTED | T-CTR-01 to 16 | DEV keys only. Revocation register is in-memory (durable one is M2). V-C steps 1 to 11 implemented |
| Token and effect identity | part 3 | UNIT TESTED | T-TOK-01 to 18 | |
| Consume store | 3.4, A10 | UNIT TESTED | T-LIN-01 to 08 | single writer SQLite. No replicas, linearizability across instances not claimed |
| G5 decision engine | 10.1, 10.5 | UNIT TESTED | T-DEC-01 to 06, T-AUTH-01 to 10 | |
| G7 mediator | part 3 | UNIT TESTED | T-TOK, T-AUTH | |
| G8 audit chain | part 4 | NOT STARTED | T-CHN-01 to 18 | |
| Label function E6 | part 5 | NOT STARTED | T-LBL-01 to 12 | |
| Registry and directory G4 | part 6 | NOT STARTED | T-DIR-01 to 10 | |
| Leakage ledger | part 7 | NOT STARTED | T-LED-01 to 14 | parameters unset |
| FREAD executor | 8.2 | UNIT TESTED | T-EXE-R01 to R12 | |
| FWRITE executor | 8.3 | UNIT TESTED | T-EXE-W01 to W14 | |
| HTTP executor | 8.4 | UNIT TESTED | T-EXE-H01 to H16 | |
| MSG executor | 8.5 | UNIT TESTED | T-EXE-M01 to M12 | |
| Evidence plane E1 to E7 | parts 4, 5, 9 | NOT STARTED | T-WIT, T-ATT, T-SEC, T-EXIT | |
| Export and offline verifier | part 9 | NOT STARTED | T-PNL-01 to 14 | |
| Reference harness | part 17 | NOT STARTED | T-SCN-01 to 24 | |
| CLI | part 17 | NOT STARTED | | |
| Dashboard | part 17 | NOT STARTED | T-PNL | explanation only, never enforcement |
| Management path | 10.4 | NOT STARTED | T-MGT-01 to 12 | |
| Execution cell (CC7) | conditional | NOT STARTED | T-CC7-01 to 03 | stays conditional until gates pass |

## Platform

| Platform | Status | Notes |
|---|---|---|
| Linux x86_64 (reference) | UNIT TESTED | M0 to M2 suite 112 OK on native Linux |
| WSL2 Ubuntu 22.04 on Windows 11 | EXECUTED, USER-SUPPLIED, NOT REPRODUCED | see wsl2-results.md. FS-11 FAIL (interop on). Process isolation, network observation, host-crash durability and evidence independence open |
| Native Windows | OUTSIDE THE GUARANTEE | no claim |
