# Contributing

1. Python 3.10 or newer. Install the one dependency: `python3 -m pip install -r requirements.txt`.
2. Run everything with `make test`. Lint with `make lint`.
3. Keep test IDs. Never delete a test. A test that did not run is `NOT RUN` in docs/registers/test-register.csv, never `PASS`.
4. A new number must be a named constant marked DEV-DEFAULT or DEV-TEST, or it must come from the register. Do not invent parameters.
5. Plain words in docs. No claim that the evidence is independent.
6. Commit messages in the form `type: short summary` (for example `fix:`, `feat:`, `test:`, `docs:`).
