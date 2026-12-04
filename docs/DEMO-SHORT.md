# Demo in plain words (tier H, same author, same machine)

Setup: unzip into ~/ovg-final/overvolt-guard, `pip install --user cryptography`, `export PYTHONPATH=src`, `alias ovg='python3 -W ignore -m ovg.cli.main'`.

1. `ovg show-parameters`. Say: numbers we did not choose are unset. We did not invent them.
2. `ovg run-scene 1 --observed --out ~/ovg-demo/out`. Say: the attack was blocked, the normal action went through. The scene is labelled NOT RUN because no outside network tap exists. Read the label as it is.
3. `ovg verify-bundle --bundle ~/ovg-demo/out/scene1-V1/bundle --keys ~/ovg-demo/out/scene1-V1/judge_keys.json --anchor-pub ~/ovg-demo/out/scene1-V1/anchor_pub.hex`. See RESULT: PASS (RE-DERIVED).
4. Change four characters in chain.json (full command in DEMO.md section 3) and verify again. See RESULT: FAIL, "digest mismatch".
5. Service: `ovg guard-init --state ~/ovg-demo/state`, then `ovg guard-serve --state ~/ovg-demo/state` in terminal A. In terminal B: `submit-task --target MSG:user@example.com` is allowed. A newly registered address is refused. After `freeze`, everything is refused.
6. `ovg dashboard ...` then open http://localhost:8765/ (landing), /demo (buttons: Run attack, Run normal, Tamper, Freeze, Verify, all real), /dashboard, /results and /incidents. The pages explain. Freeze on /demo is real and lasts until the service gets a new state folder.
7. `ovg cc7`. Report what prints. Do not claim a WSL2 pass until it prints CC7_PASSED.

Do not say: Scene 1 passed, the guard is independent, secrets are reliably caught, the agent cannot bypass the guard, or anything about WSL2 you did not see. 84 of 388 register rows are NOT RUN. 304 pass, 0 fail.
