# Problem statement alignment: PS-CYB-02, Live Security Guard for AI Assistants & Tools

Statement (from the event card): a real-time security proxy that intercepts AI tool executions to stop prompt injection, hijacks, and secret leaks.
Evidence tier for everything below: H (same author, same machine). Source: register rows quoted by ID. Nothing here is independent evidence.

| Statement part | What the build does | Register rows | Gap, said plainly |
|---|---|---|---|
| Intercepts tool executions | The guard service sits between the agent and the executors. A task needs a signed contract before anything runs. No clause means refuse. | X-HRN-04, X-HRN-05, X-WIRE-03, X-SVC-02 | The scripted agent shares the process in the harness. No outside network tap exists, so Scene 1 stays NOT RUN, tier H. |
| Stops prompt injection | It does not read prompt text. It limits damage: an injected request to send to an unknown address finds no clause and an unknown directory entry, so it is refused before execution. Taint is set by the guard, not the agent. | X-HRN-05 (CONTRACT:NOCLAUSE), X-SEP-07 | No injection text classifier, no model, no dataset is included. The earlier pitch named decode-then-scan and a DeBERTa model; those are not built. |
| Stops hijacks | A changed target, a new address, or a loosening change needs the full approval sequence. Freeze refuses everything and cannot be undone by the service. | X-WIRE-03, T-MGT group, D-34 | Directory and admin are partly unit-level (D-33, D-34). |
| Stops secret leaks | Registered secret values are scanned for in outputs and the dashboard refuses a response that contains one. Canary tests show a leak is caught and a blind witness misses it. | T-WIT-04, X-HRN-06, X-SC6-07, X-PNL-15, X-SVC-07 | Only values that were registered are caught. Unregistered secrets are not. DEV-TEST marks the unset parameters. |
| Real time | Decisions are made at submit time, before execution. | X-HRN-04 | No latency was measured, so no speed claim is made. |
| Evidence anyone can re-check | Bundle verifier re-derives the verdict. A tampered bundle fails. | X-WEB-03, T-TWIN-02 | Judge keys are written by the same process, so a PASS is not independent. |

Do not say: the guard stops all prompt injection, the agent cannot bypass it, secrets are reliably caught, or anything about WSL2 not seen in the user's own output.
