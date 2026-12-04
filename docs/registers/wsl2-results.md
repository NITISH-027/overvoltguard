# WSL2 execution results (user-supplied)

Source: the user ran tools/wsl2_verify.py on his own machine and sent the output via Main on 2026-12-04 (relayed at 9:29 PM IST). I did not run it on WSL2 and have not independently reproduced it. I have the summary relayed by Main, not the raw report text. The report_sha256 given to me (18a3a5b30725d40b58adafe32247f752b989595786db07551fb2dc596e48a21d) cannot be checked against text I do not hold.

Environment as reported: Windows 11 host, Ubuntu 22.04 on WSL2, kernel 6.18.58.1-microsoft-standard-WSL2, WSL 3.0.5.0, Python 3.10.12, cryptography 3.4.8, NAT networking, repo on ext4.
Note: cryptography 3.4.8 is older than the 50.x used on the build machine. The 112 tests still passed with it, which is evidence the code does not need the newer version for what it uses. It is not a statement about the older version's security fixes.

Result as reported: PASS 19, FAIL 1, NOT RUN 4, UNVERIFIED 3, INFO 15. UT-ALL: 112 tests OK.

| ID | Reported | What it establishes | What it does not |
|---|---|---|---|
| UT-ALL | PASS | the M0 to M2 logic tests pass on this WSL2 and Python 3.10 | not an isolation result, same single-process limits as native Linux |
| FS-01 to FS-05 | PASS | dirfd-relative open, O_NOFOLLOW on final and mid-path symlinks, handle stable across a path swap, hard links share identity, on this ext4 | not tested under concurrency with a hostile process, not tested on /mnt/c |
| FS-06, 09 | PASS | case-sensitive ext4, mode bits 0600 | |
| FS-07 | PASS (as reported) | walk detects the mount crossing into /mnt/c | only while /mnt/c is mounted |
| FS-11 | FAIL | Windows interop is ON: a Linux process can launch Windows programs | this is a finding, not a script fault |
| PROC-06, 07 | PASS | an unprivileged empty network namespace can be created and blocks outbound | no zone separation exists yet, only a capability |
| DB-01 to 03 | PASS | WAL plus synchronous=FULL, kill -9 mid-write loses no committed row, second writer is refused | not host-crash or power-loss durability |
| EV-01 | PASS | hash stable on ext4 | not tamper detection (verifier is Milestone 3) |
| NET-06, EV-03, EV-06 | UNVERIFIED | | independence of any observer on this laptop |
| NOT RUN (4) | NOT RUN | | opt-in checks and EV-05 |

Open: NET-06 (independent Windows-side observation), W-DB (VM-terminate durability), EV-03 and EV-06 (host can alter evidence, tier H only), same-user process isolation (PROC-01 and 02 are INFO, zones are not separated by Linux users), interop (FS-11 FAIL), EV-05 (needs M3).
Status for the register: WSL2 is SUPPORTED-WITH-OPEN-ITEMS for dirfd, O_NOFOLLOW, ext4 boundary, SQLite WAL and process-crash durability. Not validated for process isolation, network observation, host-crash durability or evidence independence. Independent reproduction: none.

## Full unit suite on WSL2 (user-supplied, not reproduced by me)
- Source: the user's own run, relayed by Main on Dec 4, 2026 at 11:14 PM IST. I have not seen the raw output file.
- Environment as reported: WSL2 Ubuntu 22.04, Python 3.10, kernel 6.18.58.1.
- Input: the Phase 10 ZIP (SHA-256 09c4700daeec366c8bbd8292e17f3f8c07a0c4a85e8af271792e6c8ee5ce4bfa, commit 74dab43).
- Result as reported: Ran 230 tests in 22.852s, OK.
- This is the unit suite only. It is not the wsl2_verify script. It makes no claim about isolation, network observation, host-crash durability, evidence independence or Windows host behaviour. The earlier FS-11 FAIL (interop on) is unchanged.
