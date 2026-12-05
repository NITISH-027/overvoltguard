"""G2v: contract issuer (signing) and the V-C verification used by G7.

G2v never reads agent, web, tool or model output, and never holds the token key.
All time parameters (P-SKEW, P-CTR-MAX) are passed in. Nothing here invents them.
"""

from .contract import (
    ContractError,
    build_contract,
    parse_contract,
    clause,
    ground,
    render_text,
    confirm_record,
    ref,
    deny,
)
from .signer import (
    G2v,
    Refusal,
    KeyStore,
    verify_contract,
    RevocationRegister,
    MemoryRevocations,
    new_dev_root,
    SignedContract,
)

__all__ = [
    "ContractError",
    "build_contract",
    "parse_contract",
    "clause",
    "ground",
    "render_text",
    "confirm_record",
    "ref",
    "deny",
    "G2v",
    "Refusal",
    "KeyStore",
    "verify_contract",
    "RevocationRegister",
    "MemoryRevocations",
    "new_dev_root",
    "SignedContract",
]
