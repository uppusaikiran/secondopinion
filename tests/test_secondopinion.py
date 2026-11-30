import io
import json
import urllib.error

import pytest
from conftest import CLEAN, CONTESTED, FALSE_POSITIVE, REAL, V2_REPORT

from secondopinion import assess, fetch, parse
from secondopinion.cli import main
from secondopinion.knowledge import Knowledge
from secondopinion.verdict import CLEAN as CLEAN_V
from secondopinion.verdict import CONTESTED as CONTESTED_V
from secondopinion.verdict import FALSE_POSITIVE as FP_V
from secondopinion.verdict import MALICIOUS


def test_parses_v3_and_skips_unsupported_engines():
    r = parse(REAL)
    assert r.sha256 == "ab" * 32 and r.first_seen == "2023-11-14"
    assert len(r.flagged) == 11
    assert r.engines == len(r.detections) - 1  # the type-unsupported engine doesn't count


def test_parses_v2():
    r = parse(V2_REPORT)
    assert [d.engine for d in r.flagged] == ["Kaspersky", "Microsoft"] and r.engines == 4


def test_rejects_non_reports():
    with pytest.raises(ValueError):
        parse({"hello": "world"})


def test_real_threat_is_malicious_with_family():
    o = assess(parse(REAL))
    assert o.verdict == MALICIOUS and o.confidence >= 80
    assert o.family == "emotet" and o.family_support >= 8
    assert o.trusted >= 8 and o.independent >= 10


def test_shared_engine_generic_detections_are_a_false_positive():
    o = assess(parse(FALSE_POSITIVE))
    assert o.detections == 8 and o.independent == 2  # 7 copies of one engine + Cylance
    assert o.trusted == 0  # BitDefender only says "Gen:Variant": not strong evidence
    assert o.verdict == FP_V
    assert any("share a scanner" in r for r in o.reasons)
    assert any("only generically" in r for r in o.reasons)


def test_minority_named_detections_are_contested():
    o = assess(parse(CONTESTED))
    assert o.verdict == CONTESTED_V and o.family == "stealer"


def test_clean_report():
    o = assess(parse(CLEAN))
    assert o.verdict == CLEAN_V and o.confidence == 0


def test_custom_engine_knowledge(tmp_path):
    cfg = tmp_path / "engines.json"
    cfg.write_text(json.dumps({"shared": {"Cylance": "bitdefender-engine"}}))
    o = assess(parse(FALSE_POSITIVE), Knowledge.load(cfg))
    assert o.independent == 1 and any("one shared engine" in r for r in o.reasons)


def test_lookup_validates_and_keeps_key_secret(monkeypatch):
    with pytest.raises(fetch.LookupError_, match="hash"):
        fetch.lookup("not-a-hash", api_key="k")
    monkeypatch.delenv("VT_API_KEY", raising=False)
    with pytest.raises(fetch.LookupError_, match="VT_API_KEY"):
        fetch.lookup("ab" * 32)

    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"], seen["key"] = request.full_url, request.get_header("X-apikey")
        return io.BytesIO(json.dumps(REAL).encode())

    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake_urlopen)
    assert parse(fetch.lookup("AB" * 32, api_key="s3cret")).sha256 == "ab" * 32
    assert seen == {"url": fetch.API + "ab" * 32, "key": "s3cret"}


def test_lookup_explains_http_errors(monkeypatch):
    def not_found(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 404, "nf", {}, None)

    monkeypatch.setattr(fetch.urllib.request, "urlopen", not_found)
    with pytest.raises(fetch.LookupError_, match="no report"):
        fetch.lookup("ab" * 32, api_key="k")


def test_cli_check_and_fail_on(save, capsys):
    real, fp = save("real", REAL), save("fp", FALSE_POSITIVE)
    assert main(["check", str(real), str(fp)]) == 0
    out = capsys.readouterr().out
    assert "LIKELY MALICIOUS" in out and "LIKELY FALSE POSITIVE" in out and "family: emotet" in out
    assert main(["check", str(fp), "--fail-on", "malicious"]) == 0
    assert main(["check", str(real), "--fail-on", "malicious"]) == 1


def test_cli_json(save, capsys):
    assert main(["check", str(save("c", CONTESTED)), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == CONTESTED_V and data["input"].endswith("c.json")


def test_cli_lookup_saves_reports(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("VT_API_KEY", "s3cret")
    monkeypatch.setattr(
        fetch.urllib.request, "urlopen", lambda req, timeout: io.BytesIO(json.dumps(REAL).encode())
    )
    assert main(["lookup", "ab" * 32, "--save", str(tmp_path / "saved")]) == 0
    assert (tmp_path / "saved" / f"{'ab' * 32}.json").exists()
    assert "s3cret" not in capsys.readouterr().out


def test_cli_errors(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    assert main(["lookup", "ab" * 32]) == 2
    assert "VT_API_KEY" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["check", str(bad)]) == 2
