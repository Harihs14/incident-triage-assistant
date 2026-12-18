"""Tiny TF-IDF retriever over runbooks and prior incidents.

Deterministic and dependency-free on purpose: retrieval quality is inspectable,
and every piece of evidence the model may cite comes from here.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from .context import OpsContext
from .models import Evidence

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = set("a an the and or of to in on for is are was were be been it this that with at by from as if not no".split())


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP and len(t) > 1]


class Retriever:
    def __init__(self, ctx: OpsContext):
        self.docs: list[tuple[Evidence, Counter]] = []
        for rb in ctx.runbooks:
            ev = Evidence(id=rb["id"], kind="runbook", title=rb["title"], snippet=rb["text"])
            self.docs.append((ev, Counter(tokenize(rb["title"] + " " + rb["text"] + " " + rb["service"]))))
        for inc in ctx.prior_incidents:
            ev = Evidence(
                id=inc["id"], kind="prior_incident",
                title=f'{inc["title"]} ({inc["status"]})', snippet=inc["summary"],
            )
            self.docs.append((ev, Counter(tokenize(inc["title"] + " " + inc["summary"] + " " + inc["service"]))))
        n = len(self.docs)
        df: Counter = Counter()
        for _, tf in self.docs:
            df.update(set(tf))
        self.idf = {t: math.log((n + 1) / (c + 1)) + 1.0 for t, c in df.items()}

    def _vec(self, tf: Counter) -> dict[str, float]:
        return {t: c * self.idf.get(t, 1.0) for t, c in tf.items()}

    @staticmethod
    def _cos(a: dict[str, float], b: dict[str, float]) -> float:
        dot = sum(v * b.get(k, 0.0) for k, v in a.items())
        na = math.sqrt(sum(v * v for v in a.values()))
        nb = math.sqrt(sum(v * v for v in b.values()))
        return dot / (na * nb) if na and nb else 0.0

    def search(self, query: str, k: int = 4, min_score: float = 0.12) -> list[Evidence]:
        q = self._vec(Counter(tokenize(query)))
        scored = []
        for ev, tf in self.docs:
            s = self._cos(q, self._vec(tf))
            if s >= min_score:
                scored.append(Evidence(**{**ev.__dict__, "score": round(s, 3)}))
        scored.sort(key=lambda e: e.score, reverse=True)
        return scored[:k]
