"""secondopinion CLI: check saved reports, or look hashes up live."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from secondopinion import __version__
from secondopinion.fetch import LookupError_, lookup
from secondopinion.knowledge import Knowledge
from secondopinion.reports import parse
from secondopinion.verdict import CLEAN, CONTESTED, FALSE_POSITIVE, MALICIOUS, Opinion, assess

_ICON = {MALICIOUS: "✖", CONTESTED: "▲", FALSE_POSITIVE: "○", CLEAN: "✔"}
_EXIT = {"malicious": {MALICIOUS}, "contested": {MALICIOUS, CONTESTED}}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secondopinion", description="A second opinion on antivirus detections."
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--engines", type=Path, help="JSON overriding trusted/shared engines")
        sp.add_argument("--json", action="store_true")
        sp.add_argument(
            "--fail-on",
            choices=sorted(_EXIT),
            help="exit 1 if any verdict is at least this serious",
        )

    c = sub.add_parser("check", help="assess saved VirusTotal report JSON files (v2 or v3)")
    c.add_argument("reports", nargs="+", type=Path)
    common(c)

    lk = sub.add_parser("lookup", help="fetch and assess reports live (needs VT_API_KEY)")
    lk.add_argument("hashes", nargs="+")
    lk.add_argument("--save", type=Path, help="folder to keep the raw reports in")
    common(lk)
    return p


def render(o: Opinion, title: str) -> str:
    head = f"{_ICON[o.verdict]} {o.verdict.upper():<22} confidence {o.confidence:>3}/100  {title}"
    family = f"  family: {o.family}" if o.family else ""
    stats = (
        f"      {o.detections}/{o.engines} detections · {o.independent} independent · "
        f"{o.trusted} trusted{family}"
    )
    return "\n".join([head, stats, *(f"      - {r}" for r in o.reasons)])


def _opinions(args: argparse.Namespace, k: Knowledge) -> list[tuple[str, Opinion]]:
    out = []
    if args.command == "check":
        for path in args.reports:
            out.append((str(path), assess(parse(json.loads(path.read_text())), k)))
        return out
    for h in args.hashes:
        data = lookup(h)
        if args.save:
            args.save.mkdir(parents=True, exist_ok=True)
            (args.save / f"{h.lower()}.json").write_text(json.dumps(data, indent=2))
        out.append((h, assess(parse(data), k)))
    return out


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        k = Knowledge.load(args.engines) if args.engines else Knowledge()
        results = _opinions(args, k)
    except (OSError, ValueError, LookupError_) as exc:
        print(f"secondopinion: {exc}", file=sys.stderr)
        return 2
    if args.json:
        payload = [{"input": t, **o.to_dict()} for t, o in results]
        print(json.dumps(payload[0] if len(payload) == 1 else payload, indent=2))
    else:
        print("\n\n".join(render(o, t) for t, o in results))
    if args.fail_on and any(o.verdict in _EXIT[args.fail_on] for _, o in results):
        return 1
    return 0
