"""Schema-aware record handling on top of the CE-1 codec.

A schema is a name plus the ordered list of (field name, tag) pairs.
Decoding against a schema enforces: the first field is the schema identifier
string (CE-1-4), every tag matches, the field count matches exactly, and no
trailing bytes remain.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple

from .codec import CE1Error, Value, decode_record, encode_record


@dataclass(frozen=True)
class Schema:
    name: str  # for example "OVC1/effect.msg"
    fields: Tuple[Tuple[str, str], ...]  # (field name, tag) in order

    def build(self, **kw) -> bytes:
        vals: List[Value] = [("S", self.name)]
        for fname, tag in self.fields:
            if fname not in kw:
                raise CE1Error("FIELD", f"missing field {fname}")
            vals.append((tag, kw[fname]))
        extra = set(kw) - {f for f, _ in self.fields}
        if extra:
            raise CE1Error("FIELD", f"unknown fields {sorted(extra)}")
        return encode_record(vals)

    def parse(self, data: bytes) -> Dict[str, object]:
        vals = decode_record(data)
        if not vals or vals[0][0] != "S" or vals[0][1] != self.name:
            got = vals[0][1] if vals and vals[0][0] == "S" else None
            raise CE1Error("FIELD", f"schema id is not {self.name!r} (got {got!r})")
        rest = vals[1:]
        if len(rest) != len(self.fields):
            raise CE1Error("FIELD", "field count mismatch")
        out: Dict[str, object] = {}
        for (fname, tag), v in zip(self.fields, rest, strict=False):
            if v[0] != tag:
                raise CE1Error("TYPE", f"{fname}: expected tag {tag}, got {v[0]}")
            out[fname] = v[1]
        return out
