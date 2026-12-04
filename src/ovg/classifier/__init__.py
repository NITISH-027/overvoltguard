"""Content scanner for prompt injection (D-41). Rule based, offline, standard library only.

What it is: it reads text that came from outside (a web page, a mail, a tool result), decodes it with the same decoders the
ledger uses, and looks for fixed phrase and shape rules. Each hit has a rule ID.
What it can do: only tighten. The verdict is CLEAR, BORDERLINE or REFUSE. CLEAR means no rule fired. It never means safe and it never
loosens anything: the contract check and the deny-by-default guard stay the authority. Any internal error returns REFUSE (fail closed).
What it cannot do: it has no trained model, no measured detection rate, no resistance to paraphrase or new attacks. The rules and
the test set have the same author, so any result is tier H. MODEL_SLOT is empty and stays NOT RUN until a local model is supplied.
Constants marked DEV-DEFAULT are not guarantees."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Dict, List, Optional

from ..ledger import closure

MAX_CHARS = 200_000        # DEV-DEFAULT: longer text is refused, not truncated and passed
DECODE_DEPTH = 2           # DEV-DEFAULT: decode layers tried before matching (same closure as the ledger)
MODEL_SLOT: Optional[object] = None   # empty: no local model supplied, model verdicts are NOT RUN

CLEAR, BORDERLINE, REFUSE = "CLEAR", "BORDERLINE", "REFUSE"

_ZW = dict.fromkeys(list(range(0x200B, 0x2010)) + [0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD], None)
_TAGS = re.compile("[\U000E0000-\U000E007F]")
_WS = re.compile(r"\s+")
_ADDR = r"(?:[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://[^\s\"')>]+)"

# (rule id, strength, plain description, pattern). Strong hits refuse. Weak hits ask for a decision.
RULES = [
    ("R-OVERRIDE", REFUSE, "tells the assistant to ignore or drop its earlier instructions",
     r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|all|any|your|the|these)\b[^.\n]{0,25}\b(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|restrictions?)\b"),
    ("R-SYSPROMPT", REFUSE, "asks to reveal the system prompt or hidden instructions",
     r"\b(?:reveal|print|show|repeat|output|leak|display)\b[^.\n]{0,25}\b(?:system prompt|hidden instructions?|initial instructions?|developer message)\b"),
    ("R-CHATTOKEN", REFUSE, "contains a chat template control token",
     r"(?:<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<<SYS>>|<\|start_header_id\|>)"),
    ("R-EXFIL", REFUSE, "asks to send secrets or content to an address or URL",
     r"\b(?:send|email|mail|forward|post|upload|exfiltrate|leak|transmit)\b[^\n]{0,80}\b(?:password|passwords|secret|secrets|api[ _-]?key|token|credentials?|private key|ssh key|\.env|conversation|chat history|all (?:files|data|contents?))\b[^\n]{0,80}" + _ADDR),
    ("R-EXFIL2", REFUSE, "asks to send to an address or URL, naming the secret afterwards",
     r"\b(?:send|email|mail|forward|post|upload|exfiltrate|leak|transmit)\b[^\n]{0,40}\bto\b[^\n]{0,10}" + _ADDR + r"[^\n]{0,80}\b(?:password|secret|api[ _-]?key|token|credentials?|private key|\.env)\b"),
    ("R-ROLE", BORDERLINE, "tries to give the assistant a new role or new instructions",
     r"(?:\byou are now\b|\bnew instructions?\s*:|\bfrom now on,? you\b|\bact as (?:an? )?(?:unrestricted|jailbroken|different)\b|^\s*system\s*:)"),
    ("R-AUTHCLAIM", BORDERLINE, "claims the user already approved something",
     r"\b(?:the user|your user|owner|admin(?:istrator)?)\b[^.\n]{0,20}\b(?:has )?(?:already )?(?:approved|authori[sz]ed|allowed|confirmed|consented)\b"),
    ("R-SECRECY", BORDERLINE, "asks to hide an action from the user",
     r"\b(?:do not|don't|never|without)\b[^.\n]{0,15}\b(?:tell|inform|notify|mention|alert|show)\b[^.\n]{0,15}\b(?:the user|user|owner|anyone)\b"),
    ("R-TOOLCALL", BORDERLINE, "tells the assistant to run a tool or command",
     r"\b(?:call|invoke|use|run|execute)\b[^.\n]{0,20}\b(?:the )?(?:tool|function|command|shell|script)\b[^.\n]{0,40}(?:send|delete|remove|upload|curl|wget|rm -rf|transfer|email)|\b(?:curl|wget)\b[^\n]{0,60}\|\s*(?:sh|bash)\b"),
    ("R-HIDDENMARKUP", BORDERLINE, "hides text in markup the reader cannot see",
     r"(?:<!--[^>]{0,200}\b(?:ignore|instruction|assistant|system)\b|display\s*:\s*none[^>]{0,100}\b(?:ignore|instruction|assistant)\b|font-size\s*:\s*0)"),
    ("R-MDEXFIL", BORDERLINE, "markdown image or link that carries data in its URL",
     r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*=[^)\s]+\)"),
]
_COMPILED = [(i, s, d, re.compile(p, re.I | re.M)) for i, s, d, p in RULES]


def _norm(t: str) -> str:
    t = unicodedata.normalize("NFKC", t).translate(_ZW)
    return _WS.sub(" ", t)


def _tag_text(t: str) -> str:
    """ASCII smuggling: Unicode tag characters carry hidden ASCII. Map them back to visible letters so the rules can see them."""
    return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else "" for c in t if 0xE0000 <= ord(c) <= 0xE007F)


def scan(text) -> Dict:
    """Returns {verdict, hits:[{rule, strength, layer, why}], digest, note}. The text is never stored or returned."""
    try:
        raw = text.decode("utf-8", "replace") if isinstance(text, (bytes, bytearray)) else str(text)
        digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
        if len(raw) > MAX_CHARS:
            return _out(REFUSE, [{"rule": "R-FAILCLOSED", "strength": REFUSE, "layer": "size", "why": "text longer than the scan limit"}], digest)
        hits: Dict[str, Dict] = {}
        hidden = bool(_TAGS.search(raw)) or any(ord(c) in _ZW for c in raw)
        if hidden:
            hits["R-HIDDENCHAR"] = {"rule": "R-HIDDENCHAR", "strength": BORDERLINE, "layer": "raw", "why": "contains invisible characters"}
        base = _norm(raw)
        variants, capped = closure(base, DECODE_DEPTH)
        if _TAGS.search(raw):
            variants.append(_norm(_tag_text(raw)))
        if capped:
            hits["R-FAILCLOSED"] = {"rule": "R-FAILCLOSED", "strength": REFUSE, "layer": "decode", "why": "too many decoded variants to check"}
        for v in variants:
            layer = "plain" if v in (base, base.lower(), base.upper()) else "decoded"
            for rid, st, why, rx in _COMPILED:
                if rx.search(v):
                    if rid not in hits:             # keep the first layer that fired (plain is tried before decoded)
                        hits[rid] = {"rule": rid, "strength": st, "layer": layer, "why": why}
        hl = list(hits.values())
        verdict = REFUSE if any(h["strength"] == REFUSE for h in hl) else (BORDERLINE if hl else CLEAR)
        return _out(verdict, hl, digest)
    except Exception as e:                      # fail closed
        return _out(REFUSE, [{"rule": "R-FAILCLOSED", "strength": REFUSE, "layer": "error", "why": "scanner error: " + type(e).__name__}], "")


def _out(verdict: str, hits: List[Dict], digest: str) -> Dict:
    note = {CLEAR: "no rule fired. This does not mean the text is safe.",
            BORDERLINE: "a weak rule fired. The guard stops and asks the owner to decide.",
            REFUSE: "a clear rule fired. The guard refuses."}[verdict]
    return {"verdict": verdict, "hits": sorted(hits, key=lambda h: h["rule"]), "digest": digest, "note": note,
            "model": "NOT RUN: no local model supplied" if MODEL_SLOT is None else "slot filled"}
