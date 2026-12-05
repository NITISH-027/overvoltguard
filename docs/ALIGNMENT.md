# Problem statement alignment: PS-CYB-02, Live Security Guard for AI Assistants & Tools

Statement (from the event card): a real-time security proxy that intercepts AI tool executions to stop prompt injection, hijacks, and secret leaks.
Evidence tier for everything below: H (the author ran everything, same machine). Most code is one author; four rule groups use patterns from Axora AgentGuard (THIRD_PARTY.md). Source: register rows quoted by ID. Nothing here is independent evidence.

| Statement part | What the build does | Register rows | Gap, said plainly |
|---|---|---|---|
| Intercepts tool executions | The guard service sits between the agent and the executors. A task needs a signed contract before anything runs. No clause means refuse. | X-HRN-04, X-HRN-05, X-WIRE-03, X-SVC-02 | The scripted agent shares the process in the harness. No outside network tap exists, so Scene 1 stays NOT RUN, tier H. |
| Stops prompt injection | Two layers. (1) Damage limit: an injected request to send to an unknown address finds no clause and an unknown directory entry, so it is refused before execution. Taint is set by the guard, not the agent. (2) A rule based text scanner (D-41) plus a small trained model (D-45) that decodes base64, hex, percent, ROT13 and Unicode tricks, then refuses clear injection phrases, and stops on weak ones. Both only tighten and fail closed. | X-HRN-05 (CONTRACT:NOCLAUSE), X-SEP-07, X-CLS-01 to X-CLS-11, X-MDL-01 to X-MDL-08, X-AGT-01, X-AXR-01 to X-AXR-05, X-SHP-01 to X-SHP-04, X-INJ-01, X-CTR-01 to X-CTR-02, X-WEB-08 | The rules alone miss paraphrases (X-CLS-09). The small model was measured on public held-out data (docs/model/MODEL_CARD.md): about 0.63 recall on a source it never saw, with false alarms, so it misses many attacks. One author, tier H, no adaptive attacker. A pretrained transformer such as DeBERTa is NOT RUN (X-CLS-12). The owner decision path for a weak hit is not built. |
| Stops hijacks | A changed target, a new address, or a loosening change needs the full approval sequence. Freeze refuses everything and cannot be undone by the service. | X-WIRE-03, T-MGT group, D-34 | Directory and admin are partly unit-level (D-33, D-34). |
| Stops secret leaks | Registered secret values are scanned for in outputs and the dashboard refuses a response that contains one. Canary tests show a leak is caught and a blind witness misses it. | T-WIT-04, X-HRN-06, X-SC6-07, X-PNL-15, X-SVC-07 | Only values that were registered are caught. Unregistered secrets are not. DEV-TEST marks the unset parameters. |
| Real time | Decisions are made at submit time, before execution. | X-HRN-04 | No latency was measured, so no speed claim is made. |
| Evidence anyone can re-check | Bundle verifier re-derives the verdict. A tampered bundle fails. | X-WEB-03, T-TWIN-02 | Judge keys are written by the same process, so a PASS is not independent. |

Do not say: the guard stops all prompt injection, the agent cannot bypass it, secrets are reliably caught, or anything about WSL2 not seen in the user's own output.

## Requirement to feature to test

| Requirement (from the statement) | Feature | Where in code | Tests |
|---|---|---|---|
| Intercept tool executions | Signed contract, deny by default | src/ovg/g2v, src/ovg/g4, src/ovg/g7 | X-HRN-04, X-WIRE-03, X-SVC-02 |
| Stop prompt injection | Decode-then-scan rules, tighten only | src/ovg/classifier | X-CLS-01 to X-CLS-11 |
| Stop hijacks | Address directory, look-alike flags, freeze | src/ovg/service, src/ovg/admin | X-SVC-02, X-WIRE-03 |
| Stop secret leaks | Ledger match on registered secrets | src/ovg/ledger | X-LED-11, T-WIT-04 |
| Show what happened | Hash chain, evidence bundle, verifier | src/ovg/g8, src/ovg/evidence | X-WEB-03, T-TWIN-02 |
| Usable by a person | Web UI, accessible and responsive | src/ovg/web, src/ovg/dash | X-WEB-07, X-WEB-09, X-WEB-10 |

Every ID above is checked against docs/registers/test-register.csv by test X-DOC-01.
