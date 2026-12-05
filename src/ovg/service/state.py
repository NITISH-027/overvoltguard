"""Constants and first-time setup of the guard state directory."""

from __future__ import annotations

import json
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..harness.harness import DEV_PARAMS  # DEV-TEST values, printed in the manifest

SEC = 1_000_000
P_TICK_US = 10 * SEC  # DEV-TEST, not P-TICK
LOOSEN_KINDS = {
    "retire-resource",
    "promote-principal",
    "unfreeze",
    "reset-coverage",
    "edit-resource",
    "retire-principal",
}
TIGHTEN_KINDS = {"register-resource", "register-principal-candidate", "freeze"}
COVERED_ENCODINGS = [
    "original",
    "lower case",
    "upper case",
    "base64",
    "base64url",
    "hex",
    "percent-encoding",
    "ROT13",
    "HTML numeric entities",
    "\\u and \\x escapes",
]


def _now() -> int:
    return int(time.time() * 1e6)


def init_state(state: str, dev_test_ledger: bool = False) -> None:
    os.makedirs(state, exist_ok=True)
    kp = os.path.join(state, "keys.json")
    if os.path.exists(kp):
        raise FileExistsError("state already initialised")
    wk = Ed25519PrivateKey.generate()
    raw = wk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(
            {
                "writer_seed": raw.hex(),
                "k_reg": os.urandom(32).hex(),
                "note": "DEV keys, same Unix user, not for real use",
            },
            f,
        )
    manifest = {
        "bundle_id": "DEV-service",
        "run_id": "svc-" + os.urandom(4).hex(),
        "scene": "service",
        "created_at": _now(),
        "creator": "guard service (DEV)",
        "chain_id": "svc-chain",
        "guard_operator": "guard-ops",
        "required": {"res": False, "sink": False, "net": False},
        "anchor_declared": False,
        "tiers": {},
        "source_ids": {},
        "att_source_id": "att",
        "events": [],
        "parameters": dict(DEV_PARAMS),
        "label_rules_version": "phase9-s5.4",
        "cc7": "NONE",
        "real_executor": "n/a",
        "real_adapter": "n/a",
    }
    json.dump(manifest, open(os.path.join(state, "manifest.json"), "w"), sort_keys=True)
    params = {"mode": "UNSET"}
    if dev_test_ledger:
        params = {
            "mode": "DEV-TEST (visibly marked, not chosen parameters)",
            "values": dict(p_n=4, p_l=8, p_theta=0.5, p_theta_alert=0.25, p_minreg=8, p_depth=2, p_rate=50),
        }
    json.dump(params, open(os.path.join(state, "params.json"), "w"))
