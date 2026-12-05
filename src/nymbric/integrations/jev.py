"""Jev (TypeSafe System One) integration for context analysis.

Jev is a "System One" model: unstructured state in, typed probabilistic
decisions out. It does NOT generate strings and it does NOT fetch or search the
web. It answers a fixed set of *questions* (primitives) about a *state* you
supply, returning a calibrated probability with every answer:

    Choice  -> pick one option from a labelled set   -> choice + probabilities + confidence
    Score   -> position on an ordered rubric (0..N-1) -> score  + probabilities + confidence
    Noul    -> is this statement true?               -> noul (0..1)

In Nymbric it is used for the *decision* half of context gathering that the old
CSS-selector scraping tried (and failed) to do: given page text or aggregated
evidence as the state, decide which lure template fits, how personalized a lure
is, and how well a candidate fact is supported. The raw web *fetch* is a
separate concern (Jev cannot do it) and is left to the OSINT/search layer.

API: POST https://api.typesafe.ai/v1/systemone  (Authorization: Bearer <key>)
Reads the key from the TYPESAFE_API_KEY environment variable. When no key is
set, a deterministic mock client is used so the pipeline runs fully offline,
consistent with the rest of Nymbric's mock-first design.
"""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass, field
from typing import Any

import requests

logger = logging.getLogger(__name__)

JEV_ENDPOINT = "https://api.typesafe.ai/v1/systemone"
JEV_MODEL = "jev-latest"


# -- question primitives ---------------------------------------------------
def Choice(instructions: str, criteria: dict[str, str]) -> dict[str, Any]:
    """A choice question: pick one key from ``criteria`` (label -> description)."""
    return {"type": "choice", "instructions": instructions, "criteria": criteria}


def Score(instructions: str, criteria: list[str]) -> dict[str, Any]:
    """A score question: position on an ordered rubric (index 0..len-1)."""
    return {"type": "score", "instructions": instructions, "criteria": criteria}


def Noul(instructions: str) -> dict[str, Any]:
    """A noul question: probability (0..1) that the statement is true."""
    return {"type": "noul", "instructions": instructions}


# -- answers ---------------------------------------------------------------
@dataclass
class Answer:
    """One normalized answer. Exactly one of choice/score/noul is meaningful,
    matching the question's primitive type."""

    kind: str
    choice: str | None = None
    score: int | None = None
    noul: float | None = None
    confidence: float | None = None
    probabilities: dict[str, float] = field(default_factory=dict)


@dataclass
class SystemOneResponse:
    answers: dict[str, Answer]

    def __getitem__(self, key: str) -> Answer:
        return self.answers[key]


class JevClient:
    """HTTP client for the TypeSafe System One endpoint.

    The response is normalized into :class:`Answer` objects. The raw JSON schema
    is assumed to mirror the documented SDK surface (``choices``/``scores``/
    ``nouls`` keyed by question id); :meth:`_normalize` is defensive about the
    exact shape so it degrades gracefully if the API differs.
    """

    def __init__(self, api_key: str, *, endpoint: str = JEV_ENDPOINT, model: str = JEV_MODEL, timeout: float = 30.0):
        self.api_key = api_key
        self.endpoint = endpoint
        self.model = model
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update(
            {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        )

    @property
    def is_mock(self) -> bool:
        return False

    def system_one(self, state: Any, questions: dict[str, dict[str, Any]]) -> SystemOneResponse:
        payload = {"model": self.model, "state": state, "questions": questions}
        resp = self._session.post(self.endpoint, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return self._normalize(resp.json(), questions)

    @staticmethod
    def _normalize(data: dict[str, Any], questions: dict[str, dict[str, Any]]) -> SystemOneResponse:
        choices = data.get("choices") or {}
        scores = data.get("scores") or {}
        nouls = data.get("nouls") or {}
        answers: dict[str, Answer] = {}
        for qid, q in questions.items():
            kind = q["type"]
            if kind == "choice" and qid in choices:
                c = choices[qid]
                answers[qid] = Answer(kind, choice=c.get("choice"), confidence=c.get("confidence"),
                                      probabilities=c.get("probabilities") or {})
            elif kind == "score" and qid in scores:
                s = scores[qid]
                answers[qid] = Answer(kind, score=s.get("score"), confidence=s.get("confidence"),
                                      probabilities=s.get("probabilities") or {})
            elif kind == "noul" and qid in nouls:
                n = nouls[qid]
                val = n.get("noul") if isinstance(n, dict) else n
                answers[qid] = Answer(kind, noul=val)
        return SystemOneResponse(answers)


class MockJevClient:
    """Deterministic, offline stand-in for :class:`JevClient`.

    Produces stable pseudo-calibrated answers from a hash of the state and the
    question, so runs and tests are reproducible without an API key or network.
    It is NOT a model; it only mimics the response *shape* for development.
    """

    def __init__(self, *, model: str = JEV_MODEL):
        self.model = model

    @property
    def is_mock(self) -> bool:
        return True

    @staticmethod
    def _unit(*parts: str) -> float:
        h = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
        return int(h[:8], 16) / 0xFFFFFFFF

    def system_one(self, state: Any, questions: dict[str, dict[str, Any]]) -> SystemOneResponse:
        state_str = state if isinstance(state, str) else repr(state)
        answers: dict[str, Answer] = {}
        for qid, q in questions.items():
            kind = q["type"]
            if kind == "choice":
                labels = list(q["criteria"].keys())
                # Score each label by lexical overlap with the state, tie-broken by hash.
                lowered = state_str.lower()
                scored = sorted(
                    labels,
                    key=lambda lbl: (
                        -(sum(tok in lowered for tok in (lbl.lower().split() + q["criteria"][lbl].lower().split()))),
                        -self._unit(state_str, qid, lbl),
                    ),
                )
                best = scored[0]
                probs = {lbl: round(self._unit(state_str, qid, lbl), 4) for lbl in labels}
                total = sum(probs.values()) or 1.0
                probs = {k: round(v / total, 4) for k, v in probs.items()}
                answers[qid] = Answer(kind, choice=best, confidence=round(max(probs.values()), 4), probabilities=probs)
            elif kind == "score":
                levels = q["criteria"]
                idx = int(self._unit(state_str, qid) * len(levels))
                idx = min(idx, len(levels) - 1)
                answers[qid] = Answer(kind, score=idx, confidence=round(self._unit(state_str, qid, "conf"), 4))
            elif kind == "noul":
                answers[qid] = Answer(kind, noul=round(self._unit(state_str, qid, q["instructions"]), 4))
        return SystemOneResponse(answers)


JevLike = JevClient | MockJevClient


def build_jev_client() -> JevLike:
    """Return a real :class:`JevClient` when ``TYPESAFE_API_KEY`` is set,
    otherwise a :class:`MockJevClient` so the pipeline runs offline."""
    api_key = os.environ.get("TYPESAFE_API_KEY")
    if api_key:
        logger.info("Using live Jev client (TYPESAFE_API_KEY found).")
        return JevClient(api_key)
    logger.info("TYPESAFE_API_KEY not set; using deterministic mock Jev client.")
    return MockJevClient()
