"""Jev-backed context analysis for the lure pipeline.

This is the "context gathering" decision layer: given aggregated evidence (or
raw page text) as the *state*, it uses Jev primitives to make the typed choices
the generator needs — which template fits, and how personalized the resulting
lure is. Jev supplies calibrated probabilities, which map directly onto the
confidence fields already used across Nymbric's evidence schema.

Jev cannot fetch or search; the caller is responsible for supplying the state
(evidence dict / page text) from the OSINT/search layer.
"""

from __future__ import annotations

from typing import Any

from nymbric.integrations.jev import Choice, Score, build_jev_client
from nymbric.lures.real.templates import LURE_TEMPLATES

# One-line intent per template, used as the Choice criteria.
_TEMPLATE_CRITERIA: dict[str, str] = {
    "job_offer": "Target is a professional with a public career profile; a recruiting pretext fits.",
    "invoice": "Target is associated with a company or billing relationship; a payment pretext fits.",
    "meeting_invite": "Target collaborates in a team or organization; a calendar/meeting pretext fits.",
    "security_alert": "Target has online accounts; an account-security scare pretext fits.",
    "package_delivery": "Little professional context; a generic consumer delivery pretext fits.",
    "renewal_notice": "Target likely holds a subscription or service; a renewal pretext fits.",
}

_PERSONALIZATION_LEVELS = [
    "Generic: no target-specific detail beyond the name.",
    "Low: uses public attributes (employer or location).",
    "Medium: references the target's role, team, or specific public activity.",
    "High: quotes a private or non-public detail about the target.",
]
_LEVEL_LABELS = ["generic", "low", "medium", "high"]


class JevContextAnalyzer:
    """Wraps a Jev client with lure-specific questions."""

    def __init__(self, client: Any = None):
        self.client = client or build_jev_client()

    @property
    def is_mock(self) -> bool:
        return getattr(self.client, "is_mock", True)

    def choose_template(self, context: Any) -> dict[str, Any]:
        """Pick the best-fitting lure template for the gathered context.

        Returns ``{"template": name, "confidence": float, "probabilities": {...}}``.
        Only templates that actually exist are offered as choices.
        """
        criteria = {name: _TEMPLATE_CRITERIA[name] for name in LURE_TEMPLATES if name in _TEMPLATE_CRITERIA}
        questions = {
            "template": Choice(
                instructions="Which phishing-lure pretext best fits this target's context?",
                criteria=criteria,
            )
        }
        ans = self.client.system_one(state=context, questions=questions)["template"]
        template = ans.choice if ans.choice in LURE_TEMPLATES else next(iter(LURE_TEMPLATES))
        return {"template": template, "confidence": ans.confidence, "probabilities": ans.probabilities}

    def score_personalization(self, lure_text: str, context: Any = None) -> dict[str, Any]:
        """Score how personalized a (already-generated) lure is, 0..3.

        Returns ``{"level": int, "label": str, "confidence": float}``.
        """
        state = {"lure": lure_text, "context": context} if context is not None else lure_text
        questions = {
            "personalization": Score(
                instructions="How personalized to the specific target is this lure?",
                criteria=_PERSONALIZATION_LEVELS,
            )
        }
        ans = self.client.system_one(state=state, questions=questions)["personalization"]
        level = ans.score if ans.score is not None else 0
        level = max(0, min(level, len(_LEVEL_LABELS) - 1))
        return {"level": level, "label": _LEVEL_LABELS[level], "confidence": ans.confidence}
