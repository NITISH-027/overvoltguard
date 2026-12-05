# Problem analysis: PS-CYB-02

**Statement (event card):** Live Security Guard for AI Assistants and Tools. A real-time security proxy that intercepts AI tool executions to stop prompt injection, hijacks and secret leaks.

**Root problem.** An AI assistant reads text it cannot trust (web pages, mail, tool output) and then acts with real tools. If that text steers it, the assistant can send data to the wrong place. Reading the text is not enough to prevent this, so the check must also sit at the point of action.

**Who it is for.** A person who lets an AI assistant use tools for them and wants to see, in plain words, what it may do and what it was stopped from doing.

**Objectives and how this repo answers them**
1. Nothing runs without a signed, plain-words contract. No matching clause means refuse. (G2v, G4, G7)
2. Recipients must be active directory entries. Look-alikes are flagged. (service, directory)
3. Text from outside is scanned before a task is signed. Clear injection refuses, weak signs stop for a decision. (classifier)
4. Registered secret values are matched in outputs, including encoded and split forms. (ledger)
5. Every decision is a signed, chained record that a separate verifier can re-check. (chain, evidence)

**Success criteria (as far as this repo can show them).** Tests pass, the register says what ran and what did not, and the limits are printed next to every claim.

**Assumptions.** The AI model is untrusted. The operator is trusted. Python 3.10, Linux x86_64. One author wrote the code and the tests, and most rules. Four rule groups use patterns from Axora AgentGuard (MIT, see THIRD_PARTY.md). The author ran every test and measurement, so every result is tier H.

**Out of scope or not built.** A pretrained transformer injection model (a small trained model exists, see docs/model/MODEL_CARD.md), an outside network tap, an independent witness, the owner decision and admin path, and any measured detection rate. See docs/ALIGNMENT.md for the register rows and gaps.
