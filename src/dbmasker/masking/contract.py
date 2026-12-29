"""What two jobs must agree on so that equal values become equal pseudonyms."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from dbmasker.models import MaskRule

ALGORITHM = 1  # change when any masking method gives other results for the same key
NORMALIZATION = 1  # change when ``canonical_text`` or a notation parser changes

#: Entities found inside text, with the method used when the profile does not name one.
CANONICAL_METHODS = {"email": "email", "phone": "msisdn", "iban": "iban", "credit_card": "credit_card"}


def canonical_text(text: str) -> str:
    """One spelling per value: composed Unicode, no padding, plain numbers."""
    text = unicodedata.normalize("NFC", text.strip())
    if re.fullmatch(r"-?\d+\.\d+", text):
        text = text.rstrip("0").rstrip(".")
    return text


@dataclass(frozen=True)
class Contract:
    """The part of a mapping profile that a masker needs. Holds no key."""

    policy: dict = field(default_factory=dict)  # domain -> {"method": ..., "params": {...}}

    def domain(self, rule: MaskRule) -> str:
        return f"shared:{rule.params.get('group') or rule.category}"

    def rule_for(self, domain: str) -> MaskRule | None:
        entry = self.policy.get(domain)
        return MaskRule("text", entry["method"], dict(entry.get("params") or {}), domain) if entry else None
