"""Public Have I Been Pwned catalogue. No account or domain is sent to HIBP."""

from __future__ import annotations

from datetime import date, datetime, timezone
import json
import re
from typing import Any
from urllib.parse import urlsplit

from .discovery import _http_get_bytes

CATALOGUE = "https://haveibeenpwned.com/api/v3/breaches"
MAX_BYTES = 4 * 1024 * 1024
_EXCLUDE = ("IsFabricated", "IsRetired", "IsSpamList", "IsMalware", "IsStealerLog", "IsSensitive")


def _domain(value: str) -> str:
    # Do not collapse tenants, infer a parent domain or match on a display name.
    return value.lower().rstrip(".").removeprefix("www.")


def _index(raw: bytes) -> tuple[int, dict[str, list[dict[str, str]]]]:
    records = json.loads(raw)
    if not isinstance(records, list) or not records:
        raise ValueError("Expected a non-empty catalogue")
    by_domain: dict[str, list[dict[str, str]]] = {}
    for row in records:
        if not isinstance(row, dict) or not isinstance(row.get("Domain"), str):
            raise ValueError("Unexpected catalogue record")
        domain = _domain(row["Domain"])
        if not domain or row.get("IsVerified") is not True or any(row.get(k) is not False for k in _EXCLUDE):
            continue
        name, breached = row.get("Name"), row.get("BreachDate")
        if not isinstance(name, str) or not name or not isinstance(breached, str):
            continue
        try:
            day = date.fromisoformat(breached).isoformat()
        except ValueError:
            continue
        by_domain.setdefault(domain, []).append({"name": name, "breach_date": day, "source_url": CATALOGUE})
    return len(records), by_domain


class BreachCatalogue:
    """One bounded download per CLI invocation, including failed attempts."""

    def __init__(self) -> None:
        self._metadata: dict[str, Any] = {}
        self._by_domain: dict[str, list[dict[str, str]]] = {}

    def _load(self, timeout: float) -> None:
        status, raw, final = _http_get_bytes(
            CATALOGUE, headers={"Accept": "application/json"}, timeout=timeout, max_bytes=MAX_BYTES + 1,
        )
        self._metadata = {
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "http_status": status,
            "catalogue_size": None,
        }
        if status != 200 or final != CATALOGUE or len(raw) > MAX_BYTES:
            return
        try:
            self._metadata["catalogue_size"], self._by_domain = _index(raw)
        except (ValueError, RecursionError):
            return

    def lookup(self, vendor: str, timeout: float) -> dict[str, Any]:
        # A bare supplier name is not evidence for the CLI's guessed .com domain.
        vendor = vendor.strip()
        domain = ""
        try:
            parsed = urlsplit(vendor if "://" in vendor else "//" + vendor)
            if parsed.scheme in ("", "http", "https") and parsed.username is None:
                domain = _domain(parsed.hostname or "")
        except ValueError:
            pass
        result: dict[str, Any] = {
            "provider": "Have I Been Pwned",
            "provider_url": "https://haveibeenpwned.com/",
            "licence_url": "https://creativecommons.org/licenses/by/4.0/",
            "source_url": CATALOGUE,
            "domain": domain,
            "status": "ASK_VENDOR",
            "reason": "invalid_domain",
            "matches": [],
        }
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*", domain):
            return result
        if not self._metadata:
            self._load(timeout)
        result.update(self._metadata)
        if self._metadata["catalogue_size"] is None:
            result["reason"] = "unavailable"
        elif domain in self._by_domain:
            result.update(status="REVIEW", reason="verified_domain_match", matches=self._by_domain[domain])
        else:
            result["reason"] = "no_verified_match"
        return result
