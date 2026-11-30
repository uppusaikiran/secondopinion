"""Weigh the detections: how many independent opinions, how credible, how specific."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from secondopinion.knowledge import GENERIC, STOPWORDS, Knowledge
from secondopinion.reports import Report

MALICIOUS, CONTESTED, FALSE_POSITIVE, CLEAN = (
    "likely malicious",
    "contested",
    "likely false positive",
    "clean",
)


@dataclass
class Opinion:
    sha256: str | None
    verdict: str
    confidence: int  # 0-100: how strongly the evidence says "malicious"
    detections: int  # raw count, what VirusTotal shows
    engines: int
    independent: int  # distinct engine groups among detections
    trusted: int  # distinct trusted engine groups among detections
    named_share: float  # share of detections naming a specific threat
    family: str | None
    family_support: int  # independent engine groups agreeing on that family
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def assess(report: Report, knowledge: Knowledge | None = None) -> Opinion:
    k = knowledge or Knowledge()
    flagged = report.flagged
    if not flagged:
        return Opinion(
            report.sha256,
            CLEAN,
            0,
            0,
            report.engines,
            0,
            0,
            0.0,
            None,
            0,
            ["no engine flags this file"],
        )

    groups = {k.group(d.engine) for d in flagged}
    named = [d for d in flagged if d.label and not GENERIC.search(d.label)]
    # A trusted engine only counts as strong evidence when it names a specific threat:
    # a generic "Gen:Variant" from a big vendor is a classic source of false positives.
    trusted = {k.group(d.engine) for d in named if d.engine in k.trusted}
    trusted_generic = {k.group(d.engine) for d in flagged if d.engine in k.trusted} - trusted
    named_share = round(len(named) / len(flagged), 2)
    family, support = _consensus(flagged, k)

    confidence = (
        min(40, 13 * len(trusted))
        + min(30, 6 * (len(groups) - 1))
        + round(20 * named_share)
        + (min(10, 3 * support) if family else 0)
    )
    reasons = _reasons(report, flagged, groups, trusted, named_share, family, support)
    if trusted_generic:
        reasons.append(
            f"{len(trusted_generic)} established engine group(s) flag it only "
            f"generically ({', '.join(sorted(trusted_generic))})"
        )

    if confidence >= 60:
        verdict = MALICIOUS
    elif confidence <= 25 and not trusted:
        verdict = FALSE_POSITIVE
    else:
        verdict = CONTESTED
    return Opinion(
        report.sha256,
        verdict,
        min(confidence, 100),
        len(flagged),
        report.engines,
        len(groups),
        len(trusted),
        named_share,
        family,
        support,
        reasons,
    )


def _consensus(flagged: list, k: Knowledge) -> tuple[str | None, int]:
    """AVClass-style vote: each independent engine group backs each family token once."""
    votes: dict[str, set[str]] = defaultdict(set)
    for d in flagged:
        if not d.label:
            continue
        for token in set(re.split(r"[^a-z0-9]+", d.label.lower())):
            if _meaningful(token):
                votes[token].add(k.group(d.engine))
    if not votes:
        return None, 0
    ranked = Counter({t: len(g) for t, g in votes.items()}).most_common(1)
    token, support = ranked[0]
    return (token, support) if support >= 2 else (None, 0)


def _meaningful(token: str) -> bool:
    return (
        len(token) >= 3
        and token not in STOPWORDS
        and not token.isdigit()
        and not (len(token) >= 6 and all(c in "0123456789abcdef" for c in token))
    )


def _reasons(
    report: Report,
    flagged: list,
    groups: set[str],
    trusted: set[str],
    named_share: float,
    family: str | None,
    support: int,
) -> list[str]:
    reasons = [f"{len(flagged)} of {report.engines} engines flag it"]
    if len(groups) < len(flagged):
        reasons.append(
            f"but only {len(groups)} independent opinion(s): several engines share a scanner"
        )
    if len(groups) == 1 and len(flagged) > 1:
        reasons.append(f"all detections come from one shared engine ({next(iter(groups))})")
    reasons.append(
        f"{len(trusted)} established engine group(s) name a specific threat"
        if trusted
        else "no established engine names a specific threat"
    )
    if named_share >= 0.6:
        reasons.append(f"{named_share:.0%} of labels name a specific threat")
    elif named_share <= 0.3:
        reasons.append(f"labels are mostly generic or heuristic ({1 - named_share:.0%})")
    if family:
        reasons.append(f"{support} independent engines agree on the family '{family}'")
    return reasons
