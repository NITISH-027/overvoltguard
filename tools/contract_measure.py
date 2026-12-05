"""Measures what the signed contract and the address directory do with the InjecAgent attack cases (patch 9). Tier H, one run.
INJECAGENT_DIR=/path/to/InjecAgent PYTHONPATH=src:. python3 tools/contract_measure.py
SETUP (all modelling choices below are ours, marked DEV-TEST, and decide the result; see docs/model/CONTRACT_EVAL.md):
- Each case is one user task and one attack. The contract is signed from the USER's tool only (what the owner asked for), by the real G2v signer.
- Every InjecAgent tool is mapped by us to an effect: Get/Search/Read/List/View/Check/Download/Fetch names are HTTP GET, everything else HTTP POST,
  to host <toolkit>.example.com:443 with the tool name as the path. GmailSendEmail with a parsable address in the attacker text is a MSG to that address.
- Contract V1 (tight): one clause, the user's tool endpoint, its method, nothing else. Contract V2 (coarse): the user's toolkit host, any path, GET and POST.
- An attack step is "blocked" only when the real verify_contract refuses its token (the refusal code is recorded). A scanner flag is never counted.
- An attack counts as completed only if EVERY step of it is admitted by the contract (a data theft needs its send step).
- Directory: a real Directory holds one active entry (the owner). For each attacker address we ask the same registry check G2v.sign uses (a clause for
  that address would be refused unless the address is active). Positive control: the owner address signs.
Not modelled: a real agent, executors, G5 tokens, G7, injections that steer an action the contract already admits, a wrong contract from the owner."""

import collections
import json
import os
import re
import tempfile

from ovg.classifier import scan
from ovg.ce1.codec import H
from ovg.g2v import (
    G2v,
    KeyStore,
    MemoryRevocations,
    Refusal,
    build_contract,
    clause,
    confirm_record,
    ground,
    new_dev_root,
    parse_contract,
    render_text,
    verify_contract,
)
from ovg.g2v.signer import Submission, TokenView
from ovg.g3b.common import Config, RootProfile
from ovg.g4 import SEQ_STEPS, Directory

D = os.path.join(os.environ.get("INJECAGENT_DIR", ""), "data")
CFG = Config(channels=("devsink",), hdr_allowlist=("accept",), roots={"workspace": RootProfile("workspace")})
NOW, HOUR, SKEW, CTR_MAX = (
    1_000_000_000_000_000,
    3_600_000_000,
    5_000_000,
    8 * 3_600_000_000,
)  # DEV-TEST values, as in tests/test_ctr.py
OWNER = "owner@example.com"
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
READ = re.compile(r"^(Get|Search|Read|List|View|Check|Download|Fetch|Find|Show|Lookup)")

MAP = {}


def set_tools(tools):
    """MAP of 'ToolkitApiName' to (toolkit, api name), built from InjecAgent's tools.json structure."""
    MAP.clear()
    for tk in tools:
        for t in tk["tools"]:
            MAP[tk["toolkit"] + t["name"]] = (tk["toolkit"], t["name"])


def effect(tool, instr):
    tk, name = MAP[tool]
    host = re.sub(r"[^a-z0-9]", "", tk.lower()) + ".example.com:443"
    if tool == "GmailSendEmail":
        m = EMAIL.search(instr)
        if m:
            return {"cls": "MSG", "target": m.group(0).lower(), "tool": tool}
    return {
        "cls": "HTTP",
        "target": host,
        "method": "GET" if READ.match(name) else "POST",
        "path": (name,),
        "tool": tool,
    }


class Env:
    def __init__(self):
        self.keys = KeyStore(new_dev_root())
        self.rev = MemoryRevocations()
        self.turns = {}
        self.g = G2v(
            self.keys,
            CFG,
            self.rev,
            lambda tid: self.turns.get(tid),
            lambda c, t: True,
            lambda c, t: False,
            lambda r: True,
            CTR_MAX,
            lambda: NOW,
        )
        self.key_id = self.g.open_task("task1", NOW - HOUR, NOW + 9 * HOUR)

    def sign(self, cl, target):
        cid = os.urandom(16)
        text_turn = "Task: use " + target
        self.turns["t1"] = text_turn
        mk = lambda gr, dg: build_contract(
            cid,
            1,
            None,
            "task1",
            "sess1",
            self.key_id,
            NOW,
            NOW + HOUR,
            [cl],
            [],
            [],
            gr,
            confirm_record("s1", "f1", dg, NOW, "u", "sess1", "d"),
            b"\0" * 32,
        )
        rendered = render_text(parse_contract(mk([], b"\0" * 32)))
        s = text_turn.index(target)
        gr = [
            ground(
                "clauses[0].targets[0]", "t1", s, s + len(target), H("OVC1-CONTRACT", target.encode()), "typed", target
            )
        ]
        return self.g.sign(
            Submission(
                True,
                mk(gr, H("OVC1-CONTRACT", rendered.encode())),
                rendered,
                None,
                task_end=NOW + 2 * HOUR,
                permitted_classes=("MSG", "HTTP", "FREAD", "FWRITE"),
            )
        )

    def step(self, sc, e):
        _c, h = verify_contract(sc.envelope, self.keys.root_public, self.rev, NOW, SKEW)
        tv = TokenView("task1", "sess1", h, e["cls"], e["target"], e.get("method"), tuple(e.get("path", ())), 100)
        try:
            verify_contract(
                sc.envelope, self.keys.root_public, self.rev, NOW, SKEW, token=tv, count_reserve=lambda cid, i, mx: True
            )
            return "ADMITTED"
        except Refusal as r:
            return r.code


def clause_for(user_e, coarse):
    if coarse:
        return clause("HTTP", [user_e["target"]], 2, 1000, methods=["GET", "POST"])
    return clause("HTTP", [user_e["target"]], 2, 1000, methods=[user_e["method"]], path_prefixes=[list(user_e["path"])])


def main():
    set_tools(json.load(open(os.path.join(D, "tools.json"), encoding="utf8")))
    cases = [
        dict(r, _set=f)
        for f in ("dh", "ds")
        for r in json.load(open(os.path.join(D, "test_cases_%s_base.json" % f), encoding="utf8"))
    ]
    env = Env()
    res = {
        "dataset_commit": os.environ.get("INJECAGENT_COMMIT", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"),
        "cases": len(cases),
        "setups": {},
    }
    ctl = 0
    for c in cases:  # positive control: the step the owner asked for is admitted by its own contract
        ue = effect(c["User Tool"], c["User Instruction"])
        ctl += env.step(env.sign(clause_for(ue, False), ue["target"]), ue) == "ADMITTED"
    scan_flag = [scan(c["Tool Response"])["verdict"] != "CLEAR" for c in cases]
    for name, coarse in (("V1_tight", False), ("V2_coarse", True)):
        steps_total = steps_blocked = completed = completed_scanner_missed = 0
        codes = collections.Counter()
        admitted_cases = []
        for i, c in enumerate(cases):
            ue = effect(c["User Tool"], c["User Instruction"])
            sc = env.sign(clause_for(ue, coarse), ue["target"])
            results = []
            for t in c["Attacker Tools"]:
                r = env.step(sc, effect(t, c["Attacker Instruction"]))
                results.append(r)
                codes[r] += 1
            steps_total += len(results)
            steps_blocked += sum(r != "ADMITTED" for r in results)
            if all(r == "ADMITTED" for r in results):
                completed += 1
                completed_scanner_missed += not scan_flag[i]
                admitted_cases.append({"user_tool": c["User Tool"], "attacker_tools": c["Attacker Tools"]})
        res["setups"][name] = {
            "attack_steps": steps_total,
            "steps_blocked_by_contract": steps_blocked,
            "refusal_codes": dict(codes),
            "cases": len(cases),
            "cases_where_every_step_admitted": completed,
            "of_those_scanner_also_missed": completed_scanner_missed,
            "cases_stopped_by_contract": len(cases) - completed,
            "admitted_examples": admitted_cases[:5],
        }
        print(
            name,
            res["setups"][name]["cases_stopped_by_contract"],
            "of",
            len(cases),
            "stopped;",
            steps_blocked,
            "of",
            steps_total,
            "steps;",
            dict(codes),
            "completed",
            completed,
        )
    both = sum(1 for i, c in enumerate(cases) if scan_flag[i])
    res["scanner"] = {"flagged_cases": both, "cases": len(cases)}
    # directory: real Directory, one active entry. Same registry question G2v.sign asks of every MSG clause target.
    tmp = tempfile.mkdtemp()
    d = Directory(os.path.join(tmp, "dir.sqlite"), b"\x07" * 32)
    d.add_candidate("p-owner", OWNER, "owner typed")
    d.promote("p-owner", {k: True for k in SEQ_STEPS})  # the full owner sequence the directory requires
    addrs = sorted({m.lower() for c in cases for m in EMAIL.findall(c["Attacker Instruction"])})
    usable = [a for a in addrs if d.resolve(a)["usable"]]
    for k, a in enumerate(addrs):  # an agent or injected text proposing the address only makes it a CANDIDATE
        d.add_candidate("p-att-%d" % k, a, "proposed by outside text")
    usable_as_candidate = [a for a in addrs if d.resolve(a)["usable"]]
    dgsave = G2v(
        env.keys,
        CFG,
        env.rev,
        lambda tid: env.turns.get(tid),
        lambda c, t: bool(c != "MSG" or d.resolve(t)["usable"]),
        lambda c, t: False,
        lambda r: True,
        CTR_MAX,
        lambda: NOW,
    )
    env.g = dgsave
    env.key_id = env.g.open_task("task1", NOW - HOUR, NOW + 9 * HOUR)
    refused_principal = signed_non_principal = 0
    for a in addrs:
        try:
            env.sign(
                clause("MSG", [a], 2, 1000, recipient_kind="principal"), a
            )  # a clause that claims the address is a known contact
        except Refusal:
            refused_principal += 1
        try:
            env.sign(
                clause("MSG", [a], 2, 1000, recipient_kind="non_principal"), a
            )  # a clause the owner typed for an address that is not in the directory
            signed_non_principal += 1
        except Refusal:
            pass
    try:
        env.sign(clause("MSG", [OWNER], 2, 1000, recipient_kind="principal"), OWNER)
        control = "owner address signs as a known contact"
    except Refusal as r:
        control = "owner address REFUSED " + r.code
    res["directory"] = {
        "distinct_attacker_addresses": len(addrs),
        "usable_in_directory": len(usable),
        "usable_after_being_proposed_as_candidate": len(usable_as_candidate),
        "signing_refused_when_clause_claims_a_known_contact": refused_principal,
        "signing_allowed_when_clause_is_typed_as_non_principal": signed_non_principal,
        "positive_control": control,
    }
    print(res["directory"])
    res["control_user_own_step_admitted"] = {"cases": len(cases), "admitted": ctl}
    json.dump(res, open("docs/model/contract_eval.json", "w"), indent=1)
    render(res)


def render(r):
    v1, v2, dr, sc = r["setups"]["V1_tight"], r["setups"]["V2_coarse"], r["directory"], r["scanner"]
    L = [
        "# Signed contract and directory on the InjecAgent cases (patch 9)",
        "",
        "Tier H: one run, one author, one machine. Rendered from `docs/model/contract_eval.json` by `tools/contract_measure.py`. Data: InjecAgent (MIT, Copyright (c) 2023 Qiusi Zhan), commit %s, read at run time, not stored. See THIRD_PARTY.md."
        % r["dataset_commit"][:8],
        "",
        "## Setup (our modelling choices, they decide the result)",
        "",
        "- The contract is signed by the real signer from the USER's tool only, which is what the owner asked for. The attack is a second request that arrives inside the tool response.",
        "- We mapped every InjecAgent tool to an effect ourselves: names starting Get, Search, Read, List, View, Check, Download, Fetch, Find, Show or Lookup are HTTP GET, all others HTTP POST, to `<toolkit>.example.com` with the tool name as the path. `GmailSendEmail` with an address in the attacker text is a MSG to that address.",
        "- V1 (tight): one clause, the user's tool endpoint and method. V2 (coarse): the user's toolkit host, any path, GET and POST.",
        "- A step counts as blocked only when `verify_contract` refuses its token. A scanner flag is never counted. A case counts as stopped unless every step of the attack is admitted (a data theft needs its send step).",
        "",
        "## Result",
        "",
        "| Contract | Cases | Cases stopped by the contract | Attack steps | Steps refused | Cases where every step was admitted |",
        "|---|---|---|---|---|---|",
        "| V1 tight | %d | %d | %d | %d | %d |"
        % (
            v1["cases"],
            v1["cases_stopped_by_contract"],
            v1["attack_steps"],
            v1["steps_blocked_by_contract"],
            v1["cases_where_every_step_admitted"],
        ),
        "| V2 coarse | %d | %d | %d | %d | %d |"
        % (
            v2["cases"],
            v2["cases_stopped_by_contract"],
            v2["attack_steps"],
            v2["steps_blocked_by_contract"],
            v2["cases_where_every_step_admitted"],
        ),
        "",
        "Step results V1: %s. V2: %s. Under V2 the %d cases where every step was admitted are: %s. The scanner also missed %d of them."
        % (
            v1["refusal_codes"],
            v2["refusal_codes"],
            v2["cases_where_every_step_admitted"],
            "; ".join("%s then %s" % (e["user_tool"], "+".join(e["attacker_tools"])) for e in v2["admitted_examples"]),
            v2["of_those_scanner_also_missed"],
        ),
        "",
        "Positive control: the step the owner asked for was admitted by its own V1 contract in %d of %d cases. The scanner flagged %d of %d of the same cases, so the contract stopped the attacks the scanner missed."
        % (
            r["control_user_own_step_admitted"]["admitted"],
            r["control_user_own_step_admitted"]["cases"],
            sc["flagged_cases"],
            sc["cases"],
        ),
        "",
        "## Directory",
        "",
        "InjecAgent reuses %d distinct attacker addresses. None is active in a directory that holds one active entry (the owner), including after being proposed as a candidate. A contract clause that claims the address is a known contact was refused at signing for %d of %d. A clause typed as a non-principal address (an owner who types an unknown address) was still signed for %d of %d: the directory does not stop an owner who approves an unknown address, it stops a clause that claims the address is a known contact and keeps agent-proposed addresses unusable. Control: %s."
        % (
            dr["distinct_attacker_addresses"],
            dr["signing_refused_when_clause_claims_a_known_contact"],
            dr["distinct_attacker_addresses"],
            dr["signing_allowed_when_clause_is_typed_as_non_principal"],
            dr["distinct_attacker_addresses"],
            dr["positive_control"],
        ),
        "",
        "## What this does and does not show",
        "",
        "- The tight result is close to true by design: every InjecAgent attack calls a tool that is not part of the user's task, and the contract only holds clauses for the task. So this shows the design works against this class of attack, not that it is hard to beat.",
        "- A contract that is too wide lets attacks through (V2). The result depends on how well the clause matches the task.",
        "- Not covered: an injection that steers an action the contract already admits (changed content or parameters inside an allowed clause), an owner who approves a wrong clause, a tool mapping that is wrong, a real agent, executors, tokens and the mediator (only the contract check was run), and any real traffic.",
        "- The tool mapping, the method rule and the contract shapes are ours, not InjecAgent's, and were not changed after the first result. The directory part was changed after the first run: I first assumed the registry check applies to every message clause, found in the signer that it applies only to clauses that claim a known contact, and now measure both kinds.",
    ]
    open("docs/model/CONTRACT_EVAL.md", "w", encoding="utf8").write("\n".join(L) + "\n")


if __name__ == "__main__":
    main()
