<img src="assets/logo.svg" width="96" height="96" alt="secondopinion logo: two speech bubbles, a cross and a tick">

# secondopinion

**A second opinion on antivirus detections.** "8/70 on VirusTotal" can be eight independent
experts, or one licensed engine's guess repeated eight times. secondopinion reads the report and
tells you which, with reasons.

```console
$ secondopinion check emotet-report.json razy-report.json stealer-report.json
✖ LIKELY MALICIOUS       confidence  98/100  emotet-report.json
      11/34 detections · 11 independent · 10 trusted  family: emotet
      - 10 established engine group(s) name a specific threat
      - 10 independent engines agree on the family 'emotet'

○ LIKELY FALSE POSITIVE  confidence   8/100  razy-report.json
      8/40 detections · 2 independent · 0 trusted
      - but only 2 independent opinion(s): several engines share a scanner
      - labels are mostly generic or heuristic (88%)
      - 1 established engine group(s) flag it only generically (bitdefender-engine)

▲ CONTESTED              confidence  42/100  stealer-report.json
      4/28 detections · 4 independent · 0 trusted  family: stealer
```

## How it judges

| Signal | Why it matters |
|---|---|
| **Independent opinions** | Many products license another vendor's engine (for example several ship the BitDefender engine). Detections from the same engine group count **once**. |
| **Established engines** | A specific detection from an established vendor is strong evidence. A *generic* one (`Gen:Variant…`, `HEUR:…`) from the same vendor is not, because that pattern is a classic source of false positives. |
| **Specific vs generic labels** | `Trojan.Emotet` says what it is; `Unsafe`, `Malicious (score: 99)`, `ML`, `Heur` say only that something looked odd. |
| **Family consensus** | An AVClass-style vote: label tokens are cleaned of noise (`trojan`, `win32`, `gen`, hex IDs…) and each independent engine group backs a family once. Agreement across groups is strong evidence. |

Verdicts: **likely malicious** (confidence ≥ 60), **likely false positive** (≤ 25 with no
established engine naming a threat), **contested** (everything between: get a human to look),
**clean** (no detections).

## Use

```bash
pip install "secondopinion @ git+https://github.com/uppusaikiran/secondopinion"

secondopinion check report.json                       # saved v3 (or v2) report JSON
export VT_API_KEY=…                                   # your own key, read from the environment
secondopinion lookup 44d88612fea8a8f36de82e1278abb02f --save reports/
secondopinion check reports/*.json --json             # machine-readable
secondopinion check reports/*.json --fail-on malicious   # exit 1 for pipelines
```

No dependencies beyond Python 3.11+. The API key is only ever sent in the request header to
virustotal.com. It is never printed, logged or saved.

```python
import json
from secondopinion import assess, parse

opinion = assess(parse(json.load(open("report.json"))))
print(opinion.verdict, opinion.confidence, opinion.family, opinion.reasons)
```

## Tune it to your environment

Engine relationships change and aren't always public. Override or extend the defaults:

```json
{
  "trusted": ["Kaspersky", "Microsoft", "ESET-NOD32", "Sophos"],
  "shared": {"SomeNewEngine": "bitdefender-engine"}
}
```

```bash
secondopinion check report.json --engines my-engines.json
```

## With the rest of the toolkit

Settle a disputed label before it goes into your sample vault:

```bash
secondopinion check report.json --fail-on contested && sampledex ingest sample.bin --label malicious
```

See [sampledex](https://github.com/uppusaikiran/sampledex), [biopsy](https://github.com/uppusaikiran/biopsy)
and [yardstick](https://github.com/uppusaikiran/yardstick).

## Develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

Tests use synthetic reports shaped like real API responses (v2 and v3): a widely-named banking
trojan, a classic shared-engine false positive, a contested file and a clean one. Network calls
are mocked.

## History

Version 1 (2017–2018) was `VirusTotal-FP-TOOL`: it trusted five strong engines and discounted a
fixed list of engines prone to false positives. Version 2 keeps that idea and replaces the fixed
lists with engine groups, label analysis and family consensus, and works offline on saved
reports.

## License

MIT
