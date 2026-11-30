"""Optional live lookup via the VirusTotal v3 API. Standard library only.

The API key comes from the VT_API_KEY environment variable. It is sent only in the request
header to virustotal.com and is never printed, logged or stored.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

API = "https://www.virustotal.com/api/v3/files/"
_HASH = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")


class LookupError_(RuntimeError):
    pass


def lookup(file_hash: str, api_key: str | None = None, timeout: float = 30) -> dict[str, Any]:
    if not _HASH.fullmatch(file_hash):
        raise LookupError_("give an MD5, SHA-1 or SHA-256 hash")
    key = api_key or os.environ.get("VT_API_KEY")
    if not key:
        raise LookupError_("set VT_API_KEY to look reports up, or pass a saved report file")
    request = urllib.request.Request(  # noqa: S310  fixed https URL; hash validated above
        API + file_hash.lower(), headers={"x-apikey": key, "accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310  # nosec B310
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        hint = {
            401: "API key rejected",
            404: "VirusTotal has no report for this hash",
            429: "rate limit reached; wait and retry",
        }.get(exc.code, f"HTTP {exc.code}")
        raise LookupError_(hint) from None
    except urllib.error.URLError as exc:
        raise LookupError_(f"network error: {exc.reason}") from None
