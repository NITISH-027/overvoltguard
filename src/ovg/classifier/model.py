"""Trained text model for the classifier's model slot (D-45). Standard library only at run time.

What it is: a logistic regression over hashed word, word-pair and character n-gram features. It was trained offline by
tools/train_model.py. The weights are plain numbers in weights.json (no pickle, no code). This file only reads them and
computes one dot product.
What it can do: give a score between 0 and 1 for a piece of outside text. The classifier turns a high score into BORDERLINE
or REFUSE. It can never turn a verdict into CLEAR and it never approves anything.
What it cannot do: it is not independent evidence, it is mostly English, it can be fooled by paraphrase, and its numbers
depend on which dataset it is tested on. See docs/model/MODEL_CARD.md for the measured results.
The featurizer here is the same code the training script imports, so training and run time cannot drift apart."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import zlib
from typing import Dict, Optional

DIM = 1 << 16
MAX_TOKENS = 2000
WEIGHTS_PATH = os.path.join(os.path.dirname(__file__), "weights.json")
# sha256 of weights.json as shipped. A file that does not match is refused (fail closed). Set by the build, see tools/train_model.py.
WEIGHTS_SHA256 = "9cfc8575b9bd04889118ac59760c72ad467cc9aa38ac38a181b4849604ff3ae0"
_TOK = re.compile(r"\w+", re.UNICODE)


class ModelError(Exception):
    pass


def featurize(text: str) -> Dict[int, float]:
    """Sparse feature vector: log-scaled counts, L2 normalised. Deterministic across runs and machines (crc32, not hash())."""
    toks = _TOK.findall(text.lower())[:MAX_TOKENS]
    counts: Dict[int, int] = {}

    def add(s: str) -> None:
        i = zlib.crc32(s.encode("utf-8", "replace")) & (DIM - 1)
        counts[i] = counts.get(i, 0) + 1

    prev = None
    for t in toks:
        add("w:" + t)
        if prev is not None:
            add("b:" + prev + " " + t)
        prev = t
        p = " " + t + " "
        for n in (3, 4):
            for k in range(len(p) - n + 1):
                add("c:" + p[k : k + n])
    vec = {i: 1.0 + math.log(c) for i, c in counts.items()}
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
    return {i: v / norm for i, v in vec.items()}


class Model:
    def __init__(self, bias: float, weights: Dict[int, float], meta: Dict):
        self.bias, self.w, self.meta = bias, weights, meta

    def score(self, text: str) -> float:
        z = self.bias + sum(self.w.get(i, 0.0) * v for i, v in featurize(text).items())
        z = max(-30.0, min(30.0, z))
        return 1.0 / (1.0 + math.exp(-z))


_CACHE: Dict[str, Optional[Model]] = {}


def load(path: Optional[str] = None, check_hash: bool = True) -> Optional[Model]:
    """Returns the model, or None when no weights file is shipped (reported as NOT RUN). A file that is present but wrong raises
    ModelError so the caller can fail closed."""
    path = path or WEIGHTS_PATH
    if path in _CACHE:
        return _CACHE[path]
    if not os.path.exists(path):
        _CACHE[path] = None
        return None
    try:
        raw = open(path, "rb").read()
        if check_hash and hashlib.sha256(raw).hexdigest() != WEIGHTS_SHA256:
            raise ModelError("weights file does not match the pinned hash")
        d = json.loads(raw.decode("utf-8"))
        if d.get("dim") != DIM:
            raise ModelError("feature size mismatch")
        m = Model(
            float(d["bias"]),
            {int(k): float(v) for k, v in d["weights"].items()},
            {k: d[k] for k in ("model_id", "threshold_borderline", "threshold_refuse", "trained_on") if k in d},
        )
    except ModelError:
        raise
    except Exception as e:
        raise ModelError("weights file unreadable: " + type(e).__name__) from None
    _CACHE[path] = m
    return m


def model_id() -> str:
    """Short id for the chain record: first 12 hex characters of the pinned weights hash."""
    return WEIGHTS_SHA256[:12]
