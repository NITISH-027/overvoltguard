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
| G8 audit chain | part 4 | UNIT TESTED | T-CHN-01 to 18 | anchor is an in-process double (tier H). Writer key in the same process. P-TICK, P-ANCHOR unset. G5 and G7 write through ChainRecorder, unsupplied fields NULL (D-17) |
| Label function E6 | part 5 | UNIT TESTED | T-LBL-01 to 12 | 38 vectors and 2,916,000-vector check reproduce. Same author as spec model, so conformance not independent evidence |
| Registry and directory G4 | part 6 | NOT STARTED | T-DIR-01 to 10 | |
| Leakage ledger | part 7 | BUILT, mechanism only, wired in G5 and G7 | T-LED-09, 10, 13 PASS at DEV-TEST values; others NOT RUN | parameters unset; no E-L1 to E-L8 results; no real G4 registry yet |
| FREAD executor | 8.2 | UNIT TESTED | T-EXE-R01 to R12 | |
| FWRITE executor | 8.3 | UNIT TESTED | T-EXE-W01 to W14 | |
| HTTP executor | 8.4 | UNIT TESTED | T-EXE-H01 to H16 | |
| MSG executor | 8.5 | UNIT TESTED | T-EXE-M01 to M12 | |
| Evidence plane E1 to E7 | parts 4, 5, 9 | PARTLY BUILT, UNIT TESTED | T-ATT-01 to 03, T-WIT-01 to 12, T-TWIN-01 to 06, T-EXIT | E1, E2 (inotify, lower-bound counts), E3, E3b are in-process doubles, tier H. E4 is verify_chain. E5 twin for MSG only. E7 has the inventory and control canaries only: mediated half NOT RUN. T-SEC not started |
| Export and offline verifier | part 9 | UNIT TESTED | T-LBL-03, X-VER-01 to 09 | DEV directory format (D-19). V-1 to V-9. Panel (T-PNL) is M6 and not started |
| Reference harness | part 17 | PARTLY BUILT, UNIT TESTED | X-HRN-01 to 09, T-SCN-01 to 04 NOT RUN | one process, scripted agent shares it so RH-1 is NOT demonstrated. G3a is a flag-only stand-in. Network tap missing so Scene 1 is NOT RUN by the part 14 rule. Scene 2 variants a to c and Scene 6 steps 1 to 4, 6, 7 run in src/ovg/harness/scenes.py (X-SC2, X-SC6). Scene 2 d to i and Scene 6 step 5 NOT RUN |
| CLI | part 17 | BUILT, UNIT TESTED (D-30) | X-CLI-01 to 09, X-SVC-01 to 08 | all ten operations exist. The six service operations are clients of a separate service process that holds the keys and writes a chain record for every operation. run-scene still runs the harness in-process. No admin path: every loosening stays PENDING. Tier H, DEV keys, same Unix user |
| Dashboard | part 17 | PARTLY BUILT (static panel only) | X-PNL-01 to 15, T-PNL-01 to 14 NOT RUN | static HTML and text from a bundle, PNL-1 to 14 at DOM level. No server, no DB-1 task page, no DB-4 management pages. Explanation only. Pixel review by an independent person not done |
| Management path | 10.4 | NOT STARTED | T-MGT-01 to 12 | |
| Execution cell (CC7) | conditional | NOT STARTED | T-CC7-01 to 03 | stays conditional until gates pass |

| Agent and guard separation (RH-1) | 17.1 | UNIT TESTED, tier H | X-SEP-01 to 08, T-EXIT-02 to 07 | src/ovg/sep. Agent is a separate process: user, network, IPC and UTS namespaces, Landlock (fs, TCP, abstract unix, signals) and an x86_64 seccomp filter. Same Unix user and kernel, not a VM. Requires Landlock, user namespaces and x86_64, else NOT RUN and no agent starts. Not yet run on the user's WSL2 |

## Platform

| Platform | Status | Notes |
|---|---|---|
| Linux x86_64 (reference) | UNIT TESTED | suite 188 OK on native Linux at M3 piece 3.  M3 not run on WSL2 |
| WSL2 Ubuntu 22.04 on Windows 11 | EXECUTED, USER-SUPPLIED, NOT REPRODUCED | see wsl2-results.md. FS-11 FAIL (interop on). Process isolation, network observation, host-crash durability and evidence independence open |
| Native Windows | OUTSIDE THE GUARANTEE | no claim |
| Dashboard server | part 17.3 | BUILT, UNIT TESTED (D-31) | X-DSH-01 to 06 | localhost only, no login, no TLS, judge keys from files beside the bundle (not independent), no browser review, no action buttons (admin path not built) |
| Containment cell G11 (CC7) | 10.2, 14.4 | BUILT, three tests PASS in the build sandbox only (D-32) | T-CC7-01 to 03, X-CC7-04 | tier H, same kernel and user. Scene 3b NOT RUN: no off-host boundary egress log, so no CONTAINED claim from a real bundle |
| G4 directory | 6.4, 6.5 | PARTLY BUILT (D-33) | T-DIR-02, 04, 06 to 09 PASS; 01, 03, 05, 10 NOT RUN | LK-3 only. No LK-1, LK-2, staleness value, corpus. Not wired into G2v or G5. No admin path |
| Admin path and classifier | 6.4, 8, A.14 | PARTLY BUILT (D-34) | T-MGT-01 to 06, 08 to 11 PASS at unit level; 07, 12 NOT RUN | No real device, notice channel, agent-zone separation or recovery. Freeze not read by the service |
