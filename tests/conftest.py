"""Synthetic VirusTotal reports shaped like real API responses. No real hashes or samples."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

UNDETECTED = [
    "Paloalto",
    "Rising",
    "Zillya",
    "Jiangmin",
    "Baidu",
    "Tencent",
    "Yandex",
    "Zoner",
    "ClamAV",
    "K7GW",
    "Ikarus",
    "Webroot",
    "VBA32",
    "Antiy-AVL",
    "Gridinsoft",
    "Xcitium",
    "Varist",
    "Bkav",
    "TACHYON",
    "CMC",
    "SUPERAntiSpyware",
    "ViRobot",
    "Acronis",
]


def v3(flags: dict[str, str], extra_clean: list[str] | None = None, sha="ab" * 32) -> dict:
    results = {
        e: {"engine_name": e, "category": "malicious", "result": label}
        for e, label in flags.items()
    }
    for e in UNDETECTED + (extra_clean or []):
        results.setdefault(e, {"engine_name": e, "category": "undetected", "result": None})
    results["Avast-Mobile"] = {
        "engine_name": "Avast-Mobile",
        "category": "type-unsupported",
        "result": None,
    }
    return {
        "data": {
            "id": sha,
            "type": "file",
            "attributes": {
                "sha256": sha,
                "first_submission_date": 1_700_000_000,
                "last_analysis_date": 1_730_000_000,
                "names": ["invoice.exe"],
                "type_description": "Win32 EXE",
                "last_analysis_results": results,
            },
        }
    }


REAL = v3(
    {
        "Kaspersky": "Trojan-Banker.Win32.Emotet.gxt",
        "Microsoft": "Trojan:Win32/Emotet.RT!MTB",
        "Sophos": "Troj/Emotet-CVD",
        "ESET-NOD32": "Win32/Emotet.CD",
        "BitDefender": "Trojan.Emotet.AAV",
        "Fortinet": "W32/Emotet.CD!tr",
        "TrendMicro": "TrojanSpy.Win32.EMOTET.SMD",
        "McAfee": "Emotet-FRV!3A5F",
        "Avast": "Win32:Emotet-AL [Trj]",
        "Symantec": "Trojan.Emotet",
        "CrowdStrike": "win/malicious_confidence_100% (W)",
    }
)

FALSE_POSITIVE = v3(
    {
        "BitDefender": "Gen:Variant.Razy.871233",
        "Emsisoft": "Gen:Variant.Razy.871233 (B)",
        "GData": "Gen:Variant.Razy.871233",
        "MicroWorld-eScan": "Gen:Variant.Razy.871233",
        "ALYac": "Gen:Variant.Razy.871233",
        "Arcabit": "Trojan.Razy.DD4B61",
        "VIPRE": "Gen:Variant.Razy.871233",
        "Cylance": "Unsafe",
    },
    extra_clean=[
        "Kaspersky",
        "Microsoft",
        "Sophos",
        "ESET-NOD32",
        "Fortinet",
        "TrendMicro",
        "Avast",
        "McAfee",
        "Symantec",
    ],
)

CONTESTED = v3(
    {
        "Kaspersky": "HEUR:Trojan.Win32.Generic",
        "Zillya": "Trojan.Stealer.Win32.12345",
        "Ikarus": "Trojan-Spy.Stealer",
        "Jiangmin": "TrojanSpy.Stealer.abc",
    },
    extra_clean=["Microsoft", "Sophos", "ESET-NOD32", "BitDefender"],
)

V2_REPORT = {
    "sha256": "cd" * 32,
    "scan_date": "2018-08-01 10:00:00",
    "positives": 2,
    "total": 4,
    "scans": {
        "Kaspersky": {"detected": True, "result": "Trojan.Win32.Agent.xyz"},
        "Microsoft": {"detected": True, "result": "Trojan:Win32/Agent!ml"},
        "Sophos": {"detected": False, "result": None},
        "ClamAV": {"detected": False, "result": None},
    },
}

CLEAN = v3({}, extra_clean=["Kaspersky", "Microsoft"])


@pytest.fixture
def save(tmp_path: Path):
    def _save(name: str, data: dict) -> Path:
        p = tmp_path / f"{name}.json"
        p.write_text(json.dumps(data))
        return p

    return _save
