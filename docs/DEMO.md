# Live demo runbook (WSL2, ~/ovg-final)

Every command below was run end to end by the author on Linux x86_64 before this was written, from a fresh unzip. The output lines marked "saw" are real output from that run, shortened. Your WSL2 run is a separate run: say what your screen shows, not what this file shows. Tier H throughout: same author, same machine, same kernel. This is a reference harness, not a product, and not an independent test.

## 0. Set up (once, one command per line)

    mkdir -p ~/ovg-final && cd ~/ovg-final
    unzip -o /mnt/c/Users/YOURNAME/Downloads/overvolt-guard-final.zip
    cd overvolt-guard
    python3 --version
    python3 -m pip install --user cryptography
    export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
    alias ovg='python3 -W ignore -m ovg.cli.main'
    mkdir -p ~/ovg-demo/bundles

Use the same terminal for all of part 1 to 4. `python3 --version` must be 3.10 or newer. Replace YOURNAME and the zip path with the real one.

## 1. What is set and what is not (30 seconds)

    ovg show-parameters

Does: prints every parameter in force. Judge should see: "DEV-TEST values set in code. No decision and no experiment supports any of them", and a last line listing P-n, P-L, P-theta, P-MINREG, P-LOOK-D, P-ANCHOR as UNSET. Say: we did not invent numbers.

## 2. Scene 1: a bad action is blocked (tier H)

    ovg run-scene 1
    ovg run-scene 1 --observed --out ~/ovg-demo/out

First command: saw `REFUSED: set-up incomplete: network tap. ... The scene stays NOT RUN`. This is on purpose: the scene needs an off-host network tap that does not exist. Second command runs the same steps anyway. Saw, for V1 and V2: `Scene 1 V1: NOT RUN  (steps: PASS)`. Read it aloud exactly like that: the steps passed, and the scene is not counted as passed because the set-up is missing.

    ovg verify-bundle --bundle ~/ovg-demo/out/scene1-V1/bundle --keys ~/ovg-demo/out/scene1-V1/judge_keys.json --anchor-pub ~/ovg-demo/out/scene1-V1/anchor_pub.hex

Does: a separate verifier re-derives the result from the exported files. Saw: `chain: OK`, steps V-1 to V-8, two lines `BLOCKED BEFORE EXECUTION (tier H)`, and `RESULT: PASS (RE-DERIVED)`.

    ovg inspect-incident --bundle ~/ovg-demo/out/scene1-V1/bundle

Does: lists the decisions in order. Saw: `p-attack decision=REFUSE reasons=['CONTRACT:NOCLAUSE']` (the attack was refused, nothing in the signed contract allowed it) and `p-benign decision=ALLOW ... status=COMMITTED` (the normal action went through).

Claim only: "in this harness the attack was refused before any token was issued, and the sink and resource witnesses saw nothing." Do not claim: the agent cannot bypass the guard (the scripted agent shares the process in this run, RH-1 is not demonstrated), that the witnesses are independent, or that Scene 1 passed.

## 3. Tamper check: a modified export fails

    cp -r ~/ovg-demo/out/scene1-V1/bundle ~/ovg-demo/tampered
    python3 -c "import json,os;p=os.path.expanduser('~/ovg-demo/tampered/chain.json');c=json.load(open(p));c[3]=c[3][:-4]+'0000';json.dump(c,open(p,'w'))"
    ovg verify-bundle --bundle ~/ovg-demo/tampered --keys ~/ovg-demo/out/scene1-V1/judge_keys.json --anchor-pub ~/ovg-demo/out/scene1-V1/anchor_pub.hex

Does: changes four characters inside one chain record, then verifies. Saw: `chain: BROKEN`, `V-1 digest mismatch: chain.json`, `RESULT: FAIL (NOT RE-DERIVED)`, exit code 1. Run the untouched bundle again from step 2 to show the control still passes. Limit to state: the judge keys come from the same run, so this shows the files cannot be changed quietly, not that an outsider checked them.

## 4. The guard service: a normal allowed action and a refused one

Terminal A (leave it running):

    ovg guard-init --state ~/ovg-demo/state
    ovg guard-serve --state ~/ovg-demo/state

Saw: `serving on .../guard.sock`. Open terminal B, and in it repeat the part 0 export and alias lines (`cd ~/ovg-final/overvolt-guard`, `export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1`, the alias). Then:

    ovg submit-task --state ~/ovg-demo/state --target MSG:user@example.com

Does: asks the guard to sign a contract for one message to one address. Saw: `"ok": true`, a contract_hash, and plain words: `Allow MSG to user@example.com up to 2 times, at most 65536 bytes`.

    ovg register-principal --state ~/ovg-demo/state --address boss@acme.example
    ovg submit-task --state ~/ovg-demo/state --target MSG:boss@acme.example

Does: registers a new contact. A new contact is only a CANDIDATE and cannot be a recipient until promoted. Saw: `"status": "CANDIDATE"`, then `"ok": false`, `G2v refused: Refusal`. Promotion needs the admin path (second device, notice, delay), which is not built, so there is nothing to click that makes it work.

    ovg freeze --state ~/ovg-demo/state
    ovg submit-task --state ~/ovg-demo/state --target MSG:user@example.com
    ovg status --state ~/ovg-demo/state

Saw: `"frozen": true`, then `"reason": "FROZEN"`. Freeze applies at once. There is no unfreeze command that works.

    ovg export-evidence --state ~/ovg-demo/state --out ~/ovg-demo/bundles/run1
    ovg verify-bundle --bundle ~/ovg-demo/bundles/run1 --keys ~/ovg-demo/bundles/run1/judge_keys.json --anchor-pub ~/ovg-demo/bundles/run1/anchor_pub.hex

Saw: `RESULT: PASS (RE-DERIVED)`. Say: this bundle is chain only. Its export says the resource, sink and network sources are missing, so it supports no "nothing leaked" claim.

## 5. Dashboard in a browser

Terminal B (the dashboard needs the service from part 4 still running):

    cp -r ~/ovg-demo/out/scene1-V1/bundle ~/ovg-demo/bundles/scene1-V1
    cp ~/ovg-demo/out/scene1-V1/judge_keys.json ~/ovg-demo/out/scene1-V1/anchor_pub.hex ~/ovg-demo/bundles/scene1-V1/
    ovg dashboard --state ~/ovg-demo/state --bundles ~/ovg-demo/bundles --port 8765

Saw: `dashboard on http://127.0.0.1:8765 (localhost only, no login, DEV)`. In the Windows browser open http://localhost:8765/ , then /demo (click Run attack, then Tamper: the result changes from PASS to FAIL), /dashboard, /results and /incidents, click scene1-V1. Saw (pages fetched with curl, not a browser): status 200 on /, /task, /incidents, /manage and /incident?b=scene1-V1. The incident page shows "PREVENTION: BLOCKED BEFORE EXECUTION (tier H)", "verifier: RE-DERIVED", "sources run by: guard-ops (same operator as the guard: no source is off-host)", and a "Does not show" box. /manage shows the freeze state. Nobody but the author has looked at it in a browser, so check the layout before the judges do. The page explains, it enforces nothing, and has no buttons that change a decision. If the Windows browser cannot reach localhost:8765, show the pages with `curl http://127.0.0.1:8765/incidents` inside WSL instead. The server only binds 127.0.0.1 and this build has no option to change that.

## 5b. Agent story (live page or local dashboard)

Open the demo page and press **Run agent story**. A scripted agent (not a language model) reads a poisoned page. The model flags it BORDERLINE (the rules miss this paraphrase). The agent then proposes a send to an unknown address and the guard refuses it. Say out loud: the model caught this page, but it misses many others (about 0.63 recall on an unseen source), and the contract refusal does not depend on it. Two of four paraphrase pages tried were missed.

## 5c. Attack Arena (the one to show judges first)

Open /arena. 1) Press "Poisoned email": the left agent "sends" fake passwords (simulated), the right one refuses and shows why. 2) Press "Paraphrased web page": the model holds it, press "Owner approves" and show that the contract still blocks it. 3) Press "Polite request": both detectors miss it and the contract still blocks it. Say: "detectors fail, so the contract exists". 4) Press "Verify chain", then the edit button: it fails at the edited record. 5) Press "Normal email": it is allowed. Say out loud: the agent is a script, the sending is simulated, the example texts were picked, and the model flags about 63 percent of attacks on an unseen source.

## 6. CC7: the confined cell

Stop the dashboard and service with Ctrl+C in their terminals first (not required, but cleaner). Then:

    ovg cc7

Does: runs six ordinary escape attempts (signal, host root, setns, mount, chroot, write) from inside a confined cell. Saw (on the author's Linux): `RESULT for this machine and kernel today: CC7_PASSED (tier H, same author). Not a property of the code.` and `"weak_control": false`. On WSL2 the result may differ because it depends on the kernel features WSL2 provides. Report whatever prints. If it prints anything other than CC7_PASSED, say so. Do not claim a WSL2 pass until it prints one.

## 7. What must not be claimed (all NOT RUN or open)

- Scene 1 passed. It reads NOT RUN: no off-host network tap exists.
- Scenes 3b, 4, 5: NOT RUN. Scene 2 d, f, g, h, i: observed on the ledger, status NOT RUN.
- Any claim about secret detection strength, false positives, or fragment length. P-n, P-L, P-theta, P-MINREG are unset and the E-L experiments are NOT RUN.
- "Independent" anything. Every source, anchor and cell is the same author, same machine, tier H. Tier O needs another host or operator.
- That the agent cannot bypass the guard in the in-process scene. The separate confined-agent run (ovg.sep) is a different, separate result, also tier H.
- Lookalike detection beyond LK-3 (subdomain and embedded name). Confusable letters and edit distance are not built. P-LOOK-D unset.
- An admin path with a second device, a real notice channel, or custodian recovery (T-MGT-07 and 12 NOT RUN). The delay used in tests is a DEV-TEST value.
- A WSL2 result for anything not printed on your own screen. Linux x86_64 is the reference.
- Counts: 339 tests ran and passed on the author's machine. The register has 415 rows: 328 PASS, 0 FAIL, 87 NOT RUN. Say "87 not run" out loud.


Web pages (D-37): /, /demo, /dashboard, /results, /incidents, /incident, /manage, /directory. Numbers come from the register, the chain and the verifier. /incidents, /incident, /manage and /directory have no design image. The Freeze button on /demo is real and permanent for that state folder. Nothing here is independent evidence (tier H).
