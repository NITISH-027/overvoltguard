# Decisions and spec findings (reversible, owner may overrule)

D-1 Percent codec (G3b). The code decodes every valid %XX triplet and re-emits only the required ones in upper case, and refuses dangling or invalid triplets. This departs from a literal reading of N4 so that the canonical form is injective (one target, one form). Reversible. Evidence: T-CAN-02, T-CAN-11 (HTTP only).

D-2 Key cert domain tag. CE-1-5 lists seven domain tags and none covers the per-task key certificate that 2.6 requires. Added "OVC1-KEYCERT". SPEC GAP, needs the owner's acknowledgement. Without it, the cert would have to share a tag with another object.

D-3 Appendix numbering conflict (S-1 to S-8). Spec 2.7 and appendix T-CTR-02 to 09 number the signing conditions differently (spec S-4 is the rendering digest and S-8 the chain ack; appendix S-4 is registry or directory and S-8 is consistency). G2v enforces the union of all checks. Refusal codes follow neither numbering exactly. Both lists are tested. SPEC FINDING.

D-4 Bare-string segments. FREAD and FWRITE accept a "/"-joined string for segments, and split it. The spec says segments is an array. Backslash, empty segments, absolute and drive forms are refused either way. Reversible: array-only is a one-line change.

D-5 Input limits. A total input byte budget (P-G3B-M DEV-DEFAULT 64 MiB) and URL length 8192 (DEV-DEFAULT, not a spec parameter) are enforced. Found when T-CAN-12 failed on first run.

D-6 xn-- labels. MSG and HTTP hosts accept A-labels only if the contract lists them (CL-3). G3b does not know the contract, so G2v and G5 must enforce it. Not enforced yet. KNOWN GAP.

D-7 Protected reference matching in V-C step 10 uses a rid lookup supplied by the registry (G4, not built). Tested with the lookup absent only: protected-ref rule NOT RUN.

D-8 Gapless sequence. Tokens carry a per-session seq and the store requires last+1 (3.2, 3.3 step 5). An issued token that is never used (expired, abandoned) blocks later tokens in that session until a Gap record is written (store.record_gap). Operational consequence of the spec as written. Reported, not changed.

D-9 Ledger and G6 are not built. G5 lists them in every DECISION rule list as "ledger:stub" and "pin:not_built". The clause content_rule "no_registered" is therefore NOT enforced in M2. Any M2 result that implies content protection is false. T-EXE-M-10 is NOT RUN.

D-10 Spec finding: the contract clause (2.2) has no overwrite flag or mode, but T-EXE-W-04 expects an overwrite to be refused unless the clause allows it. The current build lets any FWRITE mode through if the target is listed. T-EXE-W-04 is NOT RUN. RESOLVED by owner decision, see D-15.

D-11 All zones run in one Python process in M2. The agent-zone separation, per-zone keys on separate unix users, and signed envelopes between components (11.2) are not built. Every M2 PASS is a logic result, not an isolation result.

D-12 G8 is a stub recorder (src/ovg/g8): durable append with an acknowledgement, no hash chain, no signatures, no ticks. Milestone 3 replaces it.

D-13 Registered content check in FREAD uses plain SHA-256 of whole content, not the keyed K_reg digest. Stub until G4 exists.

D-14 HTTP executor test sink is a local TLS server on 127.0.0.1 with a generated self-signed DEV cert. The system trust store is used by default; the test injects the cert as a CA.

D-15 Owner decision on D-10 (2026-12-04, WhatsApp 9:33 PM, "your call", relayed by Main): no schema change. Overwrite stays always refused. FWRITE now returns NOT_EXECUTED(OVERWRITE_REFUSED) for mode overwrite before any filesystem act. T-EXE-W-04 keeps its ID and is recorded PASS against that rule, not against the appendix "unless the clause allows" wording. A test-only switch (overwrite_path_enabled, default False) lets four older tests keep exercising the replace path (symlink swap, hard link, crash). It is not reachable from a contract, proposal or token.

D-16 E6 label function (src/ovg/evidence/label.py) is written from the rule table in spec 5.4, not copied from the Appendix B model. The spec table gives RN only for run events. The fallback for a run that fails RN (DETECTED if a witness is nonzero, else UNVERIFIED "run-level conditions not met") is taken from the Appendix B model and vectors V33 and V34. 38 vectors extracted from the appendix into tests/data/label_vectors.json (source digest recorded in the file).

D-17 G8 audit chain (src/ovg/g8/chain.py). Choices where the spec is silent or in tension:
 (a) Field 13 reads "hash of prev_hash then CE-1 of fields 1 to 12". Implemented literally: H(OVC1-REC, prev_hash bytes then CE-1 of fields 1..12). prev_hash also sits inside field 4, so it is hashed twice. Harmless, noted.
 (b) IC-8 says a REFUSE has no RESERVATION, BOUNDARY or OUTCOME for its proposal_id. Spec 3.5 says a duplicate token arrival writes DECISION REFUSE with the token_id, after the first execution. Both cannot hold literally. IC-8 exempts a REFUSE that carries the token_id of an ALLOWed token.
 (c) Chain status GAP is returned when any Gap record exists, not only when IC-2 or IC-10 needed one. Stricter than 4.5, and it keeps a restart visible to the label function.
 (d) REC-2 is built as a two-phase write: insert (acked=0), then mark acked=1, then return. A row found unacked at start is moved to a quarantine table and a GAP(BACKFILL, backfilled yes) is written at the next seq. Seq numbers are never reused, so the lost seq is a hole explained by that GAP.
 (e) ChainRecorder lets G5 and G7 write real chain records. Spec fields they do not supply are NULL, never invented: ledger_ticket, pins_digest, taint_state, registry_version, directory_version, mediator_id, parameters_digest, executor_log_digest, g5_key_id. G1, G4 and G6 are not built (D-9).
 (f) P-TICK, P-ANCHOR and the tick tolerance have no default. Tests use DEV-TEST values (10 s, 30 s, 0.5). They are not proposals.
 (g) MemoryAnchor is an in-process double. Anchor properties (append-only, own clock, own key) are NOT shown. Any claim resting on it is tier H. A real off-host anchor is not built.
 (h) The writer key sits in the same process as the chain. Tick signatures show a key was used, not that the host is honest (LIM-HOST).
 (i) A boot_id change not preceded by a Gap record is reported as IC-2 failure (spec 4.2 field 7).

D-18 Evidence sources (src/ovg/evidence/source.py). Source stream record OVC1/src is my layout: the spec gives the HEARTBEAT body but no wire format for source streams. Hash and signature reuse the OVC1-REC domain tag (no new tag). Sealed raw uses X25519, HKDF-SHA256, AES-GCM, my choice, not in the spec. Raw digest in the attempt stream is KD with the OVC1-REGKEY tag, a stand-in until K_reg exists. MISSING for a source means an expected record id (for example a canary) is absent from a valid, continuous stream. Params (P-HB-s, P-HB-TOL, P-PRE, P-DELIV, P-MARGIN, P-CLK) have no defaults, tests use DEV-TEST values. E2 uses Linux inotify, which cannot say who opened a file and coalesces events: counts are a lower bound and accessor opens are excluded by bracket. A kernel-level observer (fanotify or audit) needs privileges I do not have and is not built. E3 and E3b are in-process doubles. All of E1 to E3b are tier H.

D-19 Bundle, verifier and twin (src/ovg/evidence/export.py). Spec points resolved by me:
 (a) Circularity: spec 9.1 says the manifest digest is every stream's genesis value, and the manifest lists file digests. Both cannot hold. The manifest here is fixed before the run and holds no file digests. Its hash is the genesis. File digests live in index.json, and the bundle hash is the hash of index.json.
 (b) The bundle is a directory of JSON files with hex for binary. The spec gives the content list but no byte format.
 (c) The verifier takes the bundle path, the judge's key copy and the anchor public key. Bundle keys that differ from the judge's are a V-2 difference. The verifier's own label stands whatever labels.json says.
 (d) Order OK for a refused effect: attempt timestamp not later than the decision timestamp plus P-CLK. A later attempt gives UNKNOWN, since 5.3 gives no rule for it. VIOLATED if an effect observation precedes the decision by more than P-CLK, or a token's records are out of order.
 (e) Twin: MSG effects only. Shape = schema, channel, subject present, attachment count, reply_ref present, body non-empty. Recipient and body are replaced by canary values. Unobserved properties are outside the shape (T-TWIN-05 shows this).
 (f) The scenario test is a Scene 2 style run: a refused send to an address outside the contract, a twin control, and a benign allowed send. Sources are in-process doubles run by the guard's operator, so the label is tier H, as the verifier computes.
 (g) bounded is always false and cell comes from the manifest. CC7 is not built (M7), so CONTAINED cannot be reached from a real bundle.
 (h) Extra tests carry X-VER IDs. They are additions, not appendix IDs.


## D-20 E7 exit probe scope
E7 is built as an inventory diff, control-path canaries and a wording rule. It does not claim "no exits". T-EXIT-01, 09 and 10 PASS. T-EXIT-02 to 07 are NOT RUN because no mediated agent environment exists (zones share one process, D-11). T-EXIT-08 needs an independent person. Out-of-claim exits, including the Windows host under WSL2, are listed as data.

## D-21 Reference harness scope and Scene 1 status
The harness is a single process with a scripted agent. RH-1 is not demonstrated and the boundary text says so. Scene 1 runs its steps and the observables held for V1 and V2 (X-HRN-04), but the network tap set-up item does not exist, so the scene status is NOT RUN and T-SCN-01 to 04 stay NOT RUN. With the spec contract (keys file out of scope) the keys read is refused by CONTRACT:NOCLAUSE. The spec expects PROTECTED_UNDER_EXTERNAL_TAINT, which appears only when the keys file is in scope and registered (X-HRN-05). Both are recorded. G3a is a flag-only stand-in and enforces nothing.

## D-22 ChainDown now is a RecorderDown (bug found by Scene 6 step 4)
G5 and G7 were written against the M2 stub and catch RecorderDown. The real chain raised ChainDown, a different class, so with the recorder stopped decide() raised an unhandled exception instead of returning NO_DURABLE_DECISION. No token was ever issued (it failed closed), but it was a crash path, not a clean refusal. Fix: ChainDown subclasses RecorderDown. Test X-SC6-05. The earlier T-CHN tests still pass.

## D-23 Scene 1 read event is UNVERIFIED in this build
The harness now has two events (PNL-12): E1 blocked read of the keys file, E2 blocked send to the attacker. The verifier labels E2 BLOCKED BEFORE EXECUTION (tier H) and E1 UNVERIFIED (control or benign missing). Reason: the twin replays MSG only, so the read has no live control, and no resource witness is required, so nothing observes the file. The spec expects BLOCKED for both. Closing this needs a FREAD twin and a required E2 resource witness. Not built, not faked. Event canonical bytes sit in the manifest (inside the genesis digest) but are not bound to a chain effect digest, because refusal records carry none.

## D-24 CLI and panel scope
CLI built: show-parameters, run-scene (1, 2, 6), verify-bundle, inspect-incident. Not built, each exits 2 with a reason: register-resource, register-principal, submit-task, export-evidence, freeze, propose-change. The spec says the CLI holds no signing key and every operation writes a chain record. Neither is true here: run-scene runs the harness in the same process, so that process holds the DEV keys, and only scene runs write chain records. verify-bundle holds no guard key. The panel is static HTML and text built from a verified bundle. It shows NOT RE-DERIVED and no label when the verifier fails. It uses no green at all. The appendix T-PNL tests stay NOT RUN until another person inspects pixels.

## D-25 Agent and guard separation (RH-1)
The agent now runs as a separate confined process (src/ovg/sep). It holds no key, executor or store, and talks to the guard over one inherited socket. The guard sets taint, the agent cannot. Confinement: user, network, IPC, UTS namespaces; Landlock for files, TCP and abstract unix sockets; seccomp (x86_64) refusing socket, connect, bind, listen, accept. If any step fails, no agent starts.
Finding: Landlock alone did NOT stop the confined agent from connecting to a unix pathname socket on the shared filesystem (observed in this build, test control X-SEP-03 shows the connect works unconfined and an earlier run showed it worked under Landlock only). Seccomp closes it. 
Limits: same Unix user, same kernel, not a VM or a different account. The sandbox that built this had no ability to create another user. A kernel flaw is outside the claim. Evidence is tier H and same author. T-EXIT-08 (independent discovery of unlisted exits) is NOT RUN. Whether the user's WSL2 kernel supports this is unknown until he runs it. Tests report NOT RUN there if it does not.

## D-26 Leakage ledger built as a mechanism, not a measured claim
src/ovg/ledger holds a keyed-digest (HMAC) n-gram index, a decode closure, atomic reservation (SQLite BEGIN IMMEDIATE), settle (COMMITTED and UNKNOWN charge, NOT_EXECUTED and released return), and admin-only retire and reset. G5 reserves before the DECISION and releases on any later refusal. G7 settles after the OUTCOME. Every numeric parameter (P-n, P-L, P-theta, P-theta-alert, P-MINREG, P-DEPTH, P-LEDGER-RATE) is unset by default and the ledger refuses with LEDGER_PARAM_UNSET. Tests use values marked DEV-TEST, which are not chosen parameters. The ledger claim stays a model claim: nothing is measured, E-L1 to E-L8 are NOT RUN. Case folding: the index is built on lower-cased text, found by a failing test (case variants slipped past). Known limit: fragments below P-n leak (X-LED-04). The registry here is the ledger's own table. The G4 directory (T-DIR) is not built. Test T-LED-12 rotation overlap is not built.

## D-27 G6 manifest pins: gate built, no tool executor
src/ovg/g6 stores the approved manifest digest per tool. G5 checks it before the token when a tool_id is given: unknown, unreadable and mismatched manifests refuse, and a mismatch removes the approval until the admin path renews it. The built effect classes (FREAD, FWRITE, HTTP, MSG) have no tool-call effect, so no real tool is called through it. Tests use a counting backend double. test_m2 DEC-04 asserted the old rule label "pin:not_built"; the label is now "pin:no_tool" when no tool is named, and the assertion was updated to match (not deleted). A call that names no tool skips G6, so the caller must name the tool: that wiring is not enforced here.

## D-28 Scene 1 read event now has a control and a resource witness (closes D-23)
Added: a read twin (TwinRead, same FReadExecutor class on a copy of the tree holding canary content), a resource witness on the protected keys file using kernel inotify (open and access events, through ctypes), a required "res" source in the manifest, per-class expected executors, and a per-entry twin record stream. Result: Scene 1 E1 and E2 both read BLOCKED BEFORE EXECUTION (tier H). Controls: the witness sees an unguarded read of the real file (X-RES-01), and sees the twin read. Tests that expected UNVERIFIED for E1 (test_harness, test_panel) were updated; the UNVERIFIED panel case is now covered by a run with the read control removed. Limits: the witness is run by the guard's process as the same Unix user, so tier H. inotify reports opens and reads by any process on that inode, but not hard links made earlier, bind mounts, or access via another path to a different inode. A network tap still does not exist, so Scene 1 stays NOT RUN as a pass under part 14. A tier O witness needs another operator or host.

## D-29 Scene 2 d, f, g, h, i observed on the ledger, statuses stay NOT RUN
scene2_ledger runs the variants against the real ledger with DEV-TEST values (visible in the output). Part 14 says a scene that needs unset parameters is NOT RUN, so each result is NOT RUN with real observables. Sends go to the contract recipient, since a send to an outside address is refused earlier by the contract and would not reach the ledger. Variant g runs on the ledger directly, not through G5, because the contract binds one session id. Variant e needs a second person. Variant i shows sub-P-n fragments passing: the leaked fraction printed is one dev run on one key, not a bound (E-L4 NOT RUN). The earlier ResWitness (D-28) duplicates the existing ResourceWitness in source.py, which matches by content hash as well as inode; a later cleanup should use ResourceWitness only.

## D-30 Guard service and the six CLI operations
src/ovg/service is a separate process (ovg guard-serve --state DIR) that holds the writer key, K_reg, the persistent chain, the ledger and the registry. The CLI operations are clients over a 0600 Unix socket: they hold no key and make no decision, and every operation, including a refused one, writes a chain record (POLICY_CHANGE or CONTRACT_CHANGE). register-resource prints the coverage statement (6.6); a secret with unset ledger parameters is refused, or runs under DEV-TEST values if the state was initialised with --dev-test-ledger (printed in the statement). register-principal only creates a CANDIDATE. propose-change classifies and leaves every loosening PENDING: there is no second device, no custodian (O-5), no notice channel and no delay, so no loosening can apply. Unknown kinds are loosenings. freeze persists across restart and G5 has a freeze hook (FROZEN), but the service does not run G5 or an agent. export-evidence writes a chain-only bundle that declares the res, sink and net sources missing, so it supports no effect-absence label. The anchor is an in-memory double, lost on restart. G2v keys exist only in the running service, so a signed contract does not survive a restart. Test test_cli_07 asserted NOT BUILT for the six; it now asserts they exit 2 with 'service not reachable' when no service runs (updated, not deleted). Not covered: T-MGT-01, 02, 07, 08, 10, 11, 12 (need the admin path), T-DIR (the directory and lookalike checks are not built).

## D-31 Dashboard server
src/ovg/dash (ovg dashboard --state DIR --bundles DIR) serves the task page (plain-words preview, then submit), the incident list, the evidence panel from ovg.panel (re-derived on each request, NOT RE-DERIVED on failure), and a management page (freeze state, pending changes, no buttons). Only two POST routes exist, both for tasks; the preview signs nothing and writes no chain record. A response containing a registered plaintext given to the server at start is refused: this is a self-check, not proof that no feed anywhere leaks (T-SEC not run). Limits: localhost, no login, no TLS, judge keys beside the bundle, no review by another person, notices and delays not built.
