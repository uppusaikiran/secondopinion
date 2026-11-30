"""What secondopinion knows about engines and labels.

Engine relationships change over time and are not always public; treat these lists as a
sensible default and override them with `--engines your.json` (see README).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# Established engines whose detections v1 already treated as strong evidence, plus peers.
TRUSTED = frozenset(
    {
        "Kaspersky",
        "Microsoft",
        "Sophos",
        "Fortinet",
        "TrendMicro",
        "ESET-NOD32",
        "BitDefender",
        "Symantec",
        "Avast",
        "AVG",
        "Avira",
        "McAfee",
        "CrowdStrike",
        "SentinelOne",
        "Malwarebytes",
        "DrWeb",
        "Panda",
        "Elastic",
        "Google",
    }
)

# Engines that commonly ship another vendor's scanning engine. When only one such group fires,
# many "detections" are really one opinion repeated.
SHARED_ENGINES: dict[str, str] = {
    **dict.fromkeys(
        [
            "BitDefender",
            "Ad-Aware",
            "Emsisoft",
            "GData",
            "MicroWorld-eScan",
            "eScan",
            "Arcabit",
            "ALYac",
            "FireEye",
            "VIPRE",
            "BitDefenderTheta",
            "Lionic",
            "Cynet",
        ],
        "bitdefender-engine",
    ),
    **dict.fromkeys(["Avast", "AVG", "Avast-Mobile"], "avast-engine"),
    **dict.fromkeys(["Avira", "F-Secure", "WithSecure"], "avira-engine"),
    **dict.fromkeys(["Kaspersky", "ZoneAlarm"], "kaspersky-engine"),
    **dict.fromkeys(["McAfee", "McAfee-GW-Edition", "Trellix", "McAfeeD"], "mcafee-engine"),
    **dict.fromkeys(["Symantec", "Norton", "SymantecMobileInsight"], "symantec-engine"),
    **dict.fromkeys(["TrendMicro", "TrendMicro-HouseCall"], "trendmicro-engine"),
}

# Labels that describe "something looked odd" rather than a known family.
GENERIC = re.compile(
    r"gen(eric)?\b|gen:|\bheur|heuristic|\bml\b|machine.?learn|suspicious|unsafe|malicious"
    r"(\s*\(score|\b)|\bai\b|artemis|confidence|riskware|\bpua\b|\bpup\b|grayware|variant\.|"
    r"cloud|static\s*ai|behavesLike|deepscan|susgen|\bsmart\b|reputation|lowfi|\bdangerousobject",
    re.IGNORECASE,
)

# Words that appear in labels but say nothing about the family.
STOPWORDS = frozenset(
    {
        "trojan",
        "win32",
        "win64",
        "w32",
        "w64",
        "msil",
        "malware",
        "virus",
        "worm",
        "backdoor",
        "generic",
        "gen",
        "heur",
        "variant",
        "agent",
        "trojandownloader",
        "downloader",
        "dropper",
        "trojandropper",
        "ransom",
        "ransomware",
        "spyware",
        "adware",
        "riskware",
        "application",
        "html",
        "js",
        "vbs",
        "script",
        "macro",
        "doc",
        "pdf",
        "android",
        "linux",
        "osx",
        "elf",
        "unsafe",
        "malicious",
        "suspicious",
        "high",
        "confidence",
        "score",
        "kcloud",
        "cloud",
        "ai",
        "static",
        "behaveslike",
        "susgen",
        "trojanpsw",
        "psw",
        "win",
        "exe",
        "dll",
        "and",
        "the",
        "file",
        "packed",
        "packer",
        "obfuscated",
        "inject",
        "injector",
        "crypt",
        "krypt",
        "kryptik",
        "ml",
        "attribute",
        "highconfidence",
        "artemis",
        "malware@#",
        "tr",
        "troj",
        "vho",
        "bsc",
    }
)


@dataclass
class Knowledge:
    trusted: frozenset[str] = TRUSTED
    shared: dict[str, str] = field(default_factory=lambda: dict(SHARED_ENGINES))

    def group(self, engine: str) -> str:
        return self.shared.get(engine, engine.lower())

    @classmethod
    def load(cls, path: str | Path) -> Knowledge:
        """JSON: {"trusted": [...], "shared": {"engine": "group", ...}}; merged with defaults."""
        data = json.loads(Path(path).read_text())
        k = cls()
        if "trusted" in data:
            k.trusted = frozenset(data["trusted"])
        k.shared.update(data.get("shared", {}))
        return k
