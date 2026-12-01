#!/usr/bin/env python3
"""ct_monitor.py - Passive Certificate Transparency (CT) monitor.

Discovers certificate names associated with domains using public
Certificate Transparency (CT) logs. This tool performs NO DNS brute
forcing, port scanning, web crawling, exploitation, or any other active
reconnaissance - it only reads publicly available CT records.

CT records are public records and may be incomplete; they do not prove
that a domain is currently live or controlled by the user.

Design notes
------------
* Default source: crt.sh (public JSON API). Also registered: Cert Spotter
  (``--source certspotter``, unexpired issuances, keyless ~10 req/hour) and
  ``--source auto`` (try crt.sh, fall back to Cert Spotter on failure).
  Add another documented public CT source by subclassing ``CTSource`` and
  registering it in ``SOURCES``.
* Rate limits and terms of public sources are respected: sequential
  requests only, a pause between query patterns, exponential backoff with
  jitter on transient errors, and a minimum watch interval.
* UI: uses Rich when installed (pip/apt instructions are in README.md);
  otherwise falls back to clean plain text. Colors are disabled with
  --no-color, when NO_COLOR is set, or when output is redirected.
* Optional local SQLite history (default: ~/.local/share/ctmonitor/
  ctmonitor.db) powers the history/export commands and lets watch mode
  report only names that are newly observed after its initial baseline.

Standard library only for core operation; Rich is an optional extra.

License: MIT (see LICENSE in the repository)
"""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import os
import random
import re
import sqlite3
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TextIO

try:  # Rich is optional; everything works without it.
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich import box as rich_box

    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without Rich
    RICH_AVAILABLE = False

__version__ = "2.3.0"

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LINKS: tuple[str, ...] = (
    "GitHub: https://github.com/mrdineshpathro",
    "Instagram: https://www.instagram.com/mr_dineshpatro",
    "Buy me a coffee: https://buymeacoffee.com/mrdineshpathro",
)

DISCLAIMER = (
    "Note: CT records are public records and may be incomplete; they do "
    "not prove that a domain is currently live or controlled by the user."
)

DEFAULT_SOURCE = "crt.sh"
DEFAULT_TIMEOUT = 30.0
DEFAULT_RETRIES = 3
DEFAULT_INTERVAL = 300
MIN_INTERVAL = 60  # seconds - be polite to public CT services
QUERY_PAUSE_SECONDS = 1.0  # pause between query patterns / domains
RETRYABLE_HTTP_CODES = {408, 425, 429, 500, 502, 503, 504}
OUTPUT_FORMATS = ("txt", "json", "csv", "html")
COMMANDS = ("scan", "watch", "history", "export", "diff", "sources",
            "lookup", "expiry", "stats")

# Exit code used by `watch --once --fail-on-new` so scripts/CI can react.
EXIT_NEW_NAMES = 10

USER_AGENT = (
    f"ct-monitor/{__version__} "
    "(passive Certificate Transparency lookup; "
    "+https://github.com/mrdineshpathro)"
)

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$"
)


class CTError(Exception):
    """Fatal, user-facing problem (network, validation, storage, ...)."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def format_observed(iso: str | None) -> str:
    """Render an ISO timestamp for humans, e.g. '2026-12-01 12:00:00 UTC'."""
    if not iso:
        return "-"
    return iso.replace("T", " ").replace("+00:00", " UTC")


def short(text: str | None, limit: int = 30) -> str:
    if not text:
        return "-"
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def date_part(iso: str | None) -> str:
    return iso[:10] if iso else "-"


def issuer_label(issuer: str | None) -> str:
    """Compact issuer for tables: prefer O=, then CN=, then the raw string."""
    if not issuer:
        return "-"
    parts = [part.strip() for part in issuer.split(",")]
    for part in parts:
        if part.startswith("O="):
            return part[2:]
    for part in parts:
        if part.startswith("CN="):
            return part[3:]
    return issuer


# ---------------------------------------------------------------------------
# Domain handling
# ---------------------------------------------------------------------------


def normalize_domain(raw: str) -> str | None:
    """Clean user input and return a normalized domain, or None if invalid.

    Accepts plain domains (example.com), wildcard prefixes (*.example.com),
    trailing dots, and full URLs (https://www.example.com/path).
    """
    value = raw.strip()
    if not value:
        return None
    if "://" in value or "/" in value:
        candidate = value if "://" in value else "//" + value
        host = urllib.parse.urlparse(candidate).hostname
        if not host:
            return None
        value = host
    value = value.lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if value.startswith("."):
        value = value[1:]
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except (UnicodeError, LookupError):
            return None
    if not DOMAIN_RE.match(value):
        return None
    return value


def domain_arg(raw: str) -> str:
    """argparse type callback for DOMAIN positionals."""
    domain = normalize_domain(raw)
    if domain is None:
        raise argparse.ArgumentTypeError(
            f"invalid domain: {raw!r} (expected something like example.com)"
        )
    return domain


def load_domains_file(path_str: str) -> list[str]:
    """Read domains from a text file: one per line, '#' comments allowed."""
    path = Path(path_str)
    if not path.is_file():
        raise CTError(f"domains file not found: {path_str}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CTError(f"cannot read domains file {path_str}: {exc}") from exc

    domains: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        candidate = line.split("#", 1)[0].strip()
        if not candidate:
            continue
        domain = normalize_domain(candidate)
        if domain is None:
            invalid.append(f"line {lineno}: {candidate!r}")
        elif domain not in seen:
            seen.add(domain)
            domains.append(domain)
    if invalid:
        raise CTError(
            "invalid domain(s) in " + path_str + ": " + ", ".join(invalid)
        )
    return domains


def collect_domains(args: argparse.Namespace) -> list[str]:
    """Merge positional domains with --domains-file, validate, dedupe."""
    raw: list[str] = list(getattr(args, "domains", None) or [])
    file_path = getattr(args, "domains_file", None)
    if file_path:
        raw.extend(load_domains_file(file_path))
    seen: set[str] = set()
    ordered: list[str] = []
    for item in raw:
        domain = normalize_domain(item)
        if domain is None:
            raise CTError(f"invalid domain: {item!r}")
        if domain not in seen:
            seen.add(domain)
            ordered.append(domain)
    if not ordered:
        raise CTError(
            "no domains provided - pass one or more domains, or use "
            "--domains-file FILE"
        )
    return ordered


def validate_output_path(path_str: str) -> Path:
    """Validate an export path: not a directory, parent creatable/writable."""
    if not path_str or not path_str.strip():
        raise CTError("output path must not be empty")
    if path_str == "-":
        return Path("-")  # stdout marker - validated by export_results
    path = Path(path_str)
    if path.exists() and path.is_dir():
        raise CTError(f"output path is a directory: {path}")
    parent = path.parent if str(path.parent) else Path(".")
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CTError(f"cannot create output directory {parent}: {exc}") from exc
    if not os.access(parent, os.W_OK):
        raise CTError(f"output directory is not writable: {parent}")
    return path


# ---------------------------------------------------------------------------
# Certificate name parsing / matching / aggregation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertRecord:
    """One certificate name from one CT record (as reported by the source)."""

    name: str  # display name, wildcard prefix preserved (e.g. "*.example.com")
    base: str  # wildcard prefix stripped; used for domain matching
    wildcard: bool
    source: str
    observed_at: str
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    cert_id: str | None = None
    sha256: str | None = None


@dataclass
class NameEntry:
    """Per-name aggregate shown in tables and stored in history/exports."""

    name: str
    base: str
    wildcard: bool
    certs: int
    source: str
    observed_at: str
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    cert_id: str | None = None
    sha256: str | None = None


def normalize_name(raw: str) -> tuple[str, bool] | None:
    """Normalize one raw SAN entry -> (base, wildcard) or None if unusable."""
    name = raw.strip().lower()
    if not name:
        return None
    name = re.sub(r"\s+", "", name)  # certificate names never contain spaces
    name = name.strip('"').strip("'")
    name = name.rstrip(".")
    if not name:
        return None
    wildcard = False
    if name.startswith("*.") or name.startswith("%."):
        wildcard = True
        name = name[2:]
    elif name in {"*", "%"}:
        return None  # bare wildcard carries no information
    if not name or "*" in name or "%" in name:
        return None
    if " " in name or "/" in name:
        return None
    return name, wildcard


def split_name_values(raw: str) -> list[str]:
    """Split a name_value blob into entries (newline-separated SANs)."""
    return [piece for piece in re.split(r"[\r\n]+", raw) if piece.strip()]


def matches_domain(base: str, domain: str) -> bool:
    """True only for the requested domain and its genuine subdomains.

    Matches example.com and app.example.com, but never notexample.com
    or example.com.evil.net.
    """
    if base == domain:
        return True
    return base.endswith("." + domain)


def display_name(base: str, wildcard: bool) -> str:
    return ("*." if wildcard else "") + base


def record_is_currently_valid(
    record: CertRecord, now: datetime | None = None
) -> bool:
    """True unless the record is provably outside its validity window.

    Records with unknown dates are kept: CT logs may omit them, and
    absence of evidence is not evidence of expiry.
    """
    now = now or datetime.now(timezone.utc)
    checks = ((record.not_after, "expired"), (record.not_before, "future"))
    for raw, mode in checks:
        if not raw:
            continue
        try:
            stamp = datetime.fromisoformat(raw)
        except ValueError:
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        if mode == "expired" and stamp < now:
            return False
        if mode == "future" and stamp > now:
            return False
    return True


def aggregate_names(records: Iterable[CertRecord], domain: str) -> list[NameEntry]:
    """Deduplicate by name and merge certificate details for display."""
    grouped: dict[str, list[CertRecord]] = {}
    for record in records:
        grouped.setdefault(record.name, []).append(record)

    entries: list[NameEntry] = []
    for name, group in grouped.items():
        first = group[0]
        issuers = [r.issuer for r in group if r.issuer]
        not_before = [r.not_before for r in group if r.not_before]
        not_after = [r.not_after for r in group if r.not_after]
        ids = [r.cert_id for r in group if r.cert_id]
        shas = [r.sha256 for r in group if r.sha256]
        observed = max((r.observed_at for r in group), default=utc_now_iso())
        entries.append(
            NameEntry(
                name=name,
                base=first.base,
                wildcard=first.wildcard,
                certs=len(group),
                source=first.source,
                observed_at=observed,
                issuer=issuers[0] if issuers else None,
                not_before=min(not_before) if not_before else None,
                not_after=max(not_after) if not_after else None,
                cert_id=ids[0] if ids else None,
                sha256=shas[0] if shas else None,
            )
        )

    entries.sort(
        key=lambda e: (e.base != domain, e.wildcard, e.name)
    )
    return entries


# ---------------------------------------------------------------------------
# HTTP layer (stdlib urllib): timeout, retry, backoff, clear errors
# ---------------------------------------------------------------------------


def http_get(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, */*",
            "Accept-Encoding": "identity",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _backoff_delay(attempt: int) -> float:
    """Exponential backoff with jitter, capped at 60 seconds."""
    return min(60.0, (2.0**attempt)) + random.uniform(0.0, 1.0)


def _snippet(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    text = re.sub(r"\s+", " ", text)
    return text[:160]


def fetch_json(url: str, timeout: float, retries: int, ui: "UI") -> list[dict]:
    """GET a JSON array with retries; raise CTError with a clear message."""
    attempt = 0
    while True:
        if attempt:
            delay = _backoff_delay(attempt - 1)
            ui.warn(
                f"Transient failure (attempt {attempt}/{retries}); "
                f"retrying in {delay:.1f}s ..."
            )
            time.sleep(delay)

        raw: bytes | None = None
        try:
            raw = http_get(url, timeout)
        except urllib.error.HTTPError as exc:
            body = b""
            try:
                body = exc.read(200)
            except OSError:
                pass
            detail = _snippet(body) if body else str(exc.reason)
            if exc.code in RETRYABLE_HTTP_CODES and attempt < retries:
                if exc.code in (429, 503):
                    ui.warn(
                        f"Rate-limited / overloaded by the CT source "
                        f"(HTTP {exc.code}). Backing off ..."
                    )
                attempt += 1
                continue
            if exc.code == 429:
                raise CTError(
                    "Rate-limited by the CT source (HTTP 429). Public CT "
                    "services throttle requests - wait a few minutes and "
                    "retry, or use a longer --interval in watch mode."
                ) from exc
            if exc.code in (500, 502, 503, 504):
                raise CTError(
                    f"The CT source is temporarily unavailable "
                    f"(HTTP {exc.code}). Response: {detail}"
                ) from exc
            raise CTError(
                f"The CT source rejected the request (HTTP {exc.code}). "
                f"Response: {detail}"
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if attempt < retries:
                attempt += 1
                continue
            raise CTError(
                f"Network error while contacting the CT source: {reason}. "
                "Check your internet connection, proxy/VPN settings, or "
                "firewall, then try again."
            ) from exc

        try:
            data = json.loads(raw.decode("utf-8", errors="strict"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            if attempt < retries:
                attempt += 1
                continue
            raise CTError(
                "Malformed response from the CT source (invalid JSON). "
                "The service may be rate-limiting or returning an HTML "
                f"error page. First bytes: {_snippet(raw)!r}"
            ) from exc

        if not isinstance(data, list):
            if attempt < retries:
                attempt += 1
                continue
            raise CTError(
                "Unexpected response from the CT source: expected a JSON "
                f"array but got {type(data).__name__}. First bytes: "
                f"{_snippet(raw)!r}"
            )
        return data


# ---------------------------------------------------------------------------
# CT source abstraction (crt.sh default; registry for future sources)
# ---------------------------------------------------------------------------


class CTSource(ABC):
    """A passive, public CT source. Implement and register to add more."""

    name: str = "abstract"
    endpoint: str = ""
    description: str = ""

    @abstractmethod
    def fetch(
        self, domain: str, *, timeout: float, retries: int, ui: "UI"
    ) -> list[CertRecord]:
        """Return certificate records for *domain* (already filtered)."""

    def patterns(self, domain: str) -> list[str]:
        """Query patterns that cover the bare domain and its subdomains."""
        return [f"%.{domain}", domain]


class CrtShSource(CTSource):
    """crt.sh public JSON API (https://crt.sh/?q=...&output=json).

    Two sequential queries per domain ('%.<domain>' and '<domain>') cover
    subdomains and the bare domain. Requests are sequential with a pause;
    retries use exponential backoff. No attempt is made to bypass rate
    limits or terms of service.
    """

    name = "crt.sh"
    endpoint = "https://crt.sh/"
    description = "default - public JSON API (q, output=json)"

    def build_url(self, query: str) -> str:
        params = urllib.parse.urlencode({"q": query, "output": "json"})
        return f"{self.endpoint}?{params}"

    def _records_from_row(
        self, row: dict, domain: str | None, observed_at: str
    ) -> list[CertRecord]:
        def clean(value: object) -> str | None:
            if isinstance(value, str) and value.strip():
                return value.strip()
            return None

        issuer = clean(row.get("issuer_name"))
        not_before = clean(row.get("not_before"))
        not_after = clean(row.get("not_after"))
        raw_id = row.get("id")
        cert_id = str(raw_id) if raw_id is not None else None
        sha256 = clean(row.get("sha256"))

        blobs: list[str] = []
        for key in ("name_value", "common_name"):
            value = clean(row.get(key))
            if value:
                blobs.append(value)

        out: list[CertRecord] = []
        for blob in blobs:
            for piece in split_name_values(blob):
                parsed = normalize_name(piece)
                if parsed is None:
                    continue
                base, wildcard = parsed
                if domain is not None and not matches_domain(base, domain):
                    continue  # not the domain and not a genuine subdomain
                out.append(
                    CertRecord(
                        name=display_name(base, wildcard),
                        base=base,
                        wildcard=wildcard,
                        source=self.name,
                        observed_at=observed_at,
                        issuer=issuer,
                        not_before=not_before,
                        not_after=not_after,
                        cert_id=cert_id,
                        sha256=sha256,
                    )
                )
        return out

    def fetch(
        self, domain: str, *, timeout: float, retries: int, ui: "UI"
    ) -> list[CertRecord]:
        records: list[CertRecord] = []
        seen: set[tuple[str, str]] = set()
        for index, query in enumerate(self.patterns(domain)):
            if index:
                time.sleep(QUERY_PAUSE_SECONDS)
            ui.note(f"  query pattern: {query}")
            rows = fetch_json(self.build_url(query), timeout, retries, ui)
            observed_at = utc_now_iso()
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for record in self._records_from_row(row, domain, observed_at):
                    key = (record.name, record.cert_id or record.sha256 or "")
                    if key in seen:
                        continue  # same cert returned by both patterns
                    seen.add(key)
                    records.append(record)
        return records

    def _records_unfiltered(
        self, rows: list[dict], observed_at: str
    ) -> list[CertRecord]:
        """Parse rows without a domain filter (single-certificate lookups)."""
        records: list[CertRecord] = []
        seen: set[tuple[str, str]] = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            for record in self._records_from_row(row, None, observed_at):
                key = (record.name, record.cert_id or record.sha256 or "")
                if key in seen:
                    continue
                seen.add(key)
                records.append(record)
        return records

    def fetch_by_sha256(
        self, digest: str, *, timeout: float, retries: int, ui: "UI"
    ) -> list[CertRecord]:
        """Look up one certificate by its SHA-256 fingerprint (passive).

        Unlike a domain scan, every name on the certificate is returned -
        a fingerprint identifies a single certificate, so no domain filter
        is applied.
        """
        params = urllib.parse.urlencode({"sha256": digest, "output": "json"})
        url = f"{self.endpoint}?{params}"
        ui.note("  query: sha256 fingerprint lookup")
        rows = fetch_json(url, timeout, retries, ui)
        return self._records_unfiltered(rows, utc_now_iso())

    def fetch_by_id(
        self, cert_id: int, *, timeout: float, retries: int, ui: "UI"
    ) -> list[CertRecord]:
        """Look up one certificate by its crt.sh id (passive)."""
        params = urllib.parse.urlencode({"id": str(cert_id), "output": "json"})
        url = f"{self.endpoint}?{params}"
        ui.note(f"  query: certificate id {cert_id}")
        rows = fetch_json(url, timeout, retries, ui)
        return self._records_unfiltered(rows, utc_now_iso())


class CertSpotterSource(CTSource):
    """SSLMate Cert Spotter CT search API (https://api.certspotter.com).

    One request per page covers the domain and its subdomains
    (include_subdomains=true, match_wildcards=true). Only *unexpired*
    issuances are returned, and the keyless tier allows roughly 10
    requests per hour - this source is intended as a secondary/fallback
    source (see ``--source auto``), not a crt.sh replacement. Pagination
    follows the ``after`` cursor up to ``MAX_PAGES`` pages; if a later
    page fails (e.g. rate limited) the names collected so far are kept.
    """

    name = "certspotter"
    endpoint = "https://api.certspotter.com/v1/issuances"
    description = "SSLMate Cert Spotter - unexpired only, ~10 req/hour keyless"
    PAGE_SIZE = 100
    MAX_PAGES = 5

    def build_url(self, domain: str, after: str | None = None) -> str:
        params = [
            ("domain", domain),
            ("include_subdomains", "true"),
            ("match_wildcards", "true"),
            ("expand", "dns_names"),
            ("expand", "issuer"),
        ]
        if after:
            params.append(("after", after))
        return f"{self.endpoint}?{urllib.parse.urlencode(params)}"

    @staticmethod
    def _issuer_of(row: dict) -> str | None:
        issuer = row.get("issuer")
        if isinstance(issuer, dict):
            value = issuer.get("name") or issuer.get("friendly_name")
            if isinstance(value, str) and value.strip():
                return value.strip()
            return None
        if isinstance(issuer, str) and issuer.strip():
            return issuer.strip()
        return None

    def _records_from_row(
        self, row: dict, domain: str, observed_at: str
    ) -> list[CertRecord]:
        names = row.get("dns_names")
        if not isinstance(names, list):
            return []
        issuer = self._issuer_of(row)
        not_before = row.get("not_before")
        not_after = row.get("not_after")
        not_before = not_before if isinstance(not_before, str) else None
        not_after = not_after if isinstance(not_after, str) else None
        raw_id = row.get("id")
        cert_id = str(raw_id) if raw_id is not None else None
        out: list[CertRecord] = []
        for piece in names:
            if not isinstance(piece, str):
                continue
            parsed = normalize_name(piece)
            if parsed is None:
                continue
            base, wildcard = parsed
            if not matches_domain(base, domain):
                continue  # shared cert - not this domain
            out.append(
                CertRecord(
                    name=display_name(base, wildcard),
                    base=base,
                    wildcard=wildcard,
                    source=self.name,
                    observed_at=observed_at,
                    issuer=issuer,
                    not_before=not_before,
                    not_after=not_after,
                    cert_id=cert_id,
                    sha256=None,
                )
            )
        return out

    def fetch(
        self, domain: str, *, timeout: float, retries: int, ui: "UI"
    ) -> list[CertRecord]:
        records: list[CertRecord] = []
        seen: set[tuple[str, str]] = set()
        cursor: str | None = None
        page = 0
        while page < self.MAX_PAGES:
            page += 1
            ui.note(f"  certspotter query: {domain} (page {page})")
            try:
                rows = fetch_json(
                    self.build_url(domain, cursor), timeout, retries, ui
                )
            except CTError as exc:
                if records:
                    ui.warn(
                        f"Cert Spotter stopped early; keeping "
                        f"{len(records)} name(s): {exc}"
                    )
                    break
                raise
            if not rows:
                break
            observed_at = utc_now_iso()
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for record in self._records_from_row(row, domain, observed_at):
                    key = (record.name, record.cert_id or "")
                    if key in seen:
                        continue  # same issuance returned by both pages
                    seen.add(key)
                    records.append(record)
            last = rows[-1] if isinstance(rows[-1], dict) else None
            last_id = last.get("id") if last else None
            if last_id is None or len(rows) < self.PAGE_SIZE:
                break
            cursor = str(last_id)
            time.sleep(QUERY_PAUSE_SECONDS)
        if page >= self.MAX_PAGES:
            ui.note("  certspotter page cap reached; more issuances may exist")
        return records


class AutoSource(CTSource):
    """Try each real source in order until one succeeds (``--source auto``)."""

    name = "auto"
    endpoint = "(crt.sh, then certspotter)"
    description = "crt.sh with automatic fallback to Cert Spotter on failure"

    def __init__(self) -> None:
        self.primary = CrtShSource()
        self.fallback = CertSpotterSource()
        self.sources: tuple[CTSource, ...] = (self.primary, self.fallback)

    def fetch(
        self, domain: str, *, timeout: float, retries: int, ui: "UI"
    ) -> list[CertRecord]:
        errors: list[str] = []
        for source in self.sources:
            try:
                ui.note(f"  trying {source.name} ...")
                return source.fetch(
                    domain, timeout=timeout, retries=retries, ui=ui
                )
            except CTError as exc:
                errors.append(f"{source.name}: {exc}")
                ui.warn(f"{source.name} failed for {domain}: {exc}")
        raise CTError("all CT sources failed - " + "; ".join(errors))


SOURCES: dict[str, type[CTSource]] = {
    CrtShSource.name: CrtShSource,
    CertSpotterSource.name: CertSpotterSource,
    AutoSource.name: AutoSource,
}


def get_source(name: str) -> CTSource:
    try:
        return SOURCES[name]()
    except KeyError as exc:
        raise CTError(
            f"unknown CT source {name!r}; available: {', '.join(sorted(SOURCES))}"
        ) from exc


# ---------------------------------------------------------------------------
# Local SQLite history (optional)
# ---------------------------------------------------------------------------


def default_db_path() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "ctmonitor" / "ctmonitor.db"


class HistoryDB:
    """Tiny SQLite store: first/last seen per (domain, name) plus details."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA synchronous = NORMAL")
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS domains (
                id         INTEGER PRIMARY KEY,
                domain     TEXT UNIQUE NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS observations (
                id         INTEGER PRIMARY KEY,
                domain_id  INTEGER NOT NULL REFERENCES domains(id),
                name       TEXT NOT NULL,
                wildcard   INTEGER NOT NULL DEFAULT 0,
                issuer     TEXT,
                not_before TEXT,
                not_after  TEXT,
                cert_id    TEXT,
                sha256     TEXT,
                source     TEXT NOT NULL,
                cert_count INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen  TEXT NOT NULL,
                obs_count  INTEGER NOT NULL DEFAULT 1,
                UNIQUE(domain_id, name)
            );
            CREATE INDEX IF NOT EXISTS idx_obs_domain ON observations(domain_id);
            """
        )
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "HistoryDB":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- writes -----------------------------------------------------------

    def _domain_id(self, domain: str, now: str) -> int:
        row = self.conn.execute(
            "SELECT id FROM domains WHERE domain = ?", (domain,)
        ).fetchone()
        if row:
            self.conn.execute(
                "UPDATE domains SET last_seen = ? WHERE id = ?",
                (now, row["id"]),
            )
            return int(row["id"])
        cur = self.conn.execute(
            "INSERT INTO domains (domain, first_seen, last_seen) "
            "VALUES (?, ?, ?)",
            (domain, now, now),
        )
        return int(cur.lastrowid)

    @staticmethod
    def _earlier(a: str | None, b: str | None) -> str | None:
        if a is None:
            return b
        if b is None:
            return a
        return min(a, b)

    @staticmethod
    def _later(a: str | None, b: str | None) -> str | None:
        if a is None:
            return b
        if b is None:
            return a
        return max(a, b)

    def record_entries(
        self, domain: str, entries: Sequence[NameEntry]
    ) -> None:
        """Upsert one fetch cycle's entries for *domain*."""
        if not entries:
            return
        now = utc_now_iso()
        domain_id = self._domain_id(domain, now)
        for entry in entries:
            seen_at = entry.observed_at or now
            existing = self.conn.execute(
                "SELECT * FROM observations "
                "WHERE domain_id = ? AND name = ?",
                (domain_id, entry.name),
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO observations (domain_id, name, wildcard, "
                    "issuer, not_before, not_after, cert_id, sha256, source, "
                    "cert_count, first_seen, last_seen, obs_count) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                    (
                        domain_id,
                        entry.name,
                        1 if entry.wildcard else 0,
                        entry.issuer,
                        entry.not_before,
                        entry.not_after,
                        entry.cert_id,
                        entry.sha256,
                        entry.source,
                        entry.certs,
                        seen_at,
                        seen_at,
                    ),
                )
            else:
                self.conn.execute(
                    "UPDATE observations SET "
                    "  wildcard = ?, "
                    "  issuer = COALESCE(?, issuer), "
                    "  not_before = ?, "
                    "  not_after = ?, "
                    "  cert_id = COALESCE(?, cert_id), "
                    "  sha256 = COALESCE(?, sha256), "
                    "  source = ?, "
                    "  cert_count = ?, "
                    "  last_seen = ?, "
                    "  obs_count = obs_count + 1 "
                    "WHERE id = ?",
                    (
                        1 if entry.wildcard else 0,
                        entry.issuer,
                        self._earlier(entry.not_before, existing["not_before"]),
                        self._later(entry.not_after, existing["not_after"]),
                        entry.cert_id,
                        entry.sha256,
                        entry.source,
                        entry.certs,
                        seen_at,
                        existing["id"],
                    ),
                )
        self.conn.commit()

    # -- reads ------------------------------------------------------------

    def known_names(self, domain: str) -> set[str]:
        rows = self.conn.execute(
            "SELECT o.name FROM observations o "
            "JOIN domains d ON d.id = o.domain_id "
            "WHERE d.domain = ?",
            (domain,),
        ).fetchall()
        return {str(row["name"]) for row in rows}

    def domains_overview(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT d.domain, d.first_seen, d.last_seen, "
            "COUNT(o.id) AS names "
            "FROM domains d LEFT JOIN observations o ON o.domain_id = d.id "
            "GROUP BY d.id ORDER BY d.domain"
        ).fetchall()
        return [dict(row) for row in rows]

    def names_for(
        self, domain: str, limit: int, since: str | None = None
    ) -> list[dict]:
        sql = (
            "SELECT o.* FROM observations o "
            "JOIN domains d ON d.id = o.domain_id "
            "WHERE d.domain = ?"
        )
        params: list[object] = [domain]
        if since:
            sql += " AND o.first_seen >= ?"
            params.append(since)
        sql += " ORDER BY o.name LIMIT ?"
        params.append(max(1, limit))
        rows = self.conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def expiring(
        self, days: int, domains: Sequence[str] | None = None
    ) -> list[dict]:
        """Observations whose not_after is within *days* of now (past =
        already expired), sorted by urgency. Filtered in Python so mixed
        timestamp formats are handled safely."""
        now = datetime.now(timezone.utc)
        cutoff = now + timedelta(days=days)
        sql = (
            "SELECT d.domain, o.name, o.wildcard, o.not_after, o.issuer "
            "FROM observations o "
            "JOIN domains d ON d.id = o.domain_id "
            "WHERE o.not_after IS NOT NULL"
        )
        params: list[object] = []
        if domains:
            placeholders = ", ".join("?" for _ in domains)
            sql += f" AND d.domain IN ({placeholders})"
            params.extend(domains)
        rows = self.conn.execute(sql, params).fetchall()
        out: list[dict] = []
        for row in rows:
            try:
                target = datetime.fromisoformat(str(row["not_after"]))
            except ValueError:
                continue
            if target.tzinfo is None:
                target = target.replace(tzinfo=timezone.utc)
            if target > cutoff:
                continue
            days_left = int((target - now).total_seconds() // 86400)
            out.append(
                {
                    "domain": row["domain"],
                    "name": row["name"],
                    "wildcard": bool(row["wildcard"]),
                    "not_after": row["not_after"],
                    "issuer": row["issuer"],
                    "days_left": days_left,
                }
            )
        out.sort(key=lambda item: item["days_left"])
        return out

    def count_wildcards(self) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM observations WHERE wildcard = 1"
        ).fetchone()
        return int(row["n"])

    def count_since(self, since: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM observations WHERE first_seen >= ?",
            (since,),
        ).fetchone()
        return int(row["n"])

    def recent_additions(self, since: str, limit: int = 15) -> list[dict]:
        rows = self.conn.execute(
            "SELECT d.domain, o.name, o.first_seen "
            "FROM observations o "
            "JOIN domains d ON d.id = o.domain_id "
            "WHERE o.first_seen >= ? "
            "ORDER BY o.first_seen DESC LIMIT ?",
            (since, max(1, limit)),
        ).fetchall()
        return [dict(row) for row in rows]

    def issuer_counts(self, limit: int = 5) -> list[dict]:
        rows = self.conn.execute(
            "SELECT issuer, COUNT(*) AS n FROM observations "
            "WHERE issuer IS NOT NULL AND issuer != '' "
            "GROUP BY issuer ORDER BY n DESC, issuer LIMIT ?",
            (max(1, limit),),
        ).fetchall()
        return [dict(row) for row in rows]

    def prune(self, cutoff: str, *, dry_run: bool = False) -> tuple[int, int]:
        """Delete observations not seen since *cutoff* (ISO timestamp).

        Returns (observations_removed, domains_removed); with dry_run=True
        nothing is deleted, only the counts are computed.
        """
        obs = int(
            self.conn.execute(
                "SELECT COUNT(*) FROM observations WHERE last_seen < ?",
                (cutoff,),
            ).fetchone()[0]
        )
        doms = int(
            self.conn.execute(
                "SELECT COUNT(*) FROM domains d WHERE EXISTS ("
                " SELECT 1 FROM observations o WHERE o.domain_id = d.id"
                " AND o.last_seen < ?) AND NOT EXISTS ("
                " SELECT 1 FROM observations o2 WHERE o2.domain_id = d.id"
                " AND o2.last_seen >= ?)",
                (cutoff, cutoff),
            ).fetchone()[0]
        )
        if not dry_run:
            self.conn.execute(
                "DELETE FROM observations WHERE last_seen < ?", (cutoff,)
            )
            self.conn.execute(
                "DELETE FROM domains WHERE id NOT IN "
                "(SELECT domain_id FROM observations)"
            )
            self.conn.commit()
        return obs, doms

    def entries_for(self, domain: str, limit: int = 100_000) -> list[NameEntry]:
        """Rows for *domain* as NameEntry objects (for the export command)."""
        out: list[NameEntry] = []
        for row in self.names_for(domain, limit):
            out.append(
                NameEntry(
                    name=str(row["name"]),
                    base=str(row["name"]).lstrip("*.").rstrip("."),
                    wildcard=bool(row["wildcard"]),
                    certs=int(row["cert_count"] or 0),
                    source=str(row["source"]),
                    observed_at=str(row["last_seen"]),
                    issuer=row["issuer"],
                    not_before=row["not_before"],
                    not_after=row["not_after"],
                    cert_id=row["cert_id"],
                    sha256=row["sha256"],
                )
            )
        out.sort(key=lambda e: (e.wildcard, e.name))
        return out


def open_history(
    args: argparse.Namespace, ui: "UI", *, required: bool
) -> HistoryDB | None:
    """Open the history DB; optional for scan/watch, required for
    history/export."""
    if getattr(args, "no_history", False):
        if required:
            raise CTError("local history is disabled (--no-history)")
        return None
    path = (
        Path(getattr(args, "db", "") or "")
        if getattr(args, "db", None)
        else default_db_path()
    )
    try:
        return HistoryDB(path)
    except (OSError, sqlite3.Error) as exc:
        if required:
            raise CTError(
                f"cannot open history database {path}: {exc}"
            ) from exc
        ui.warn(f"Local history unavailable ({exc}); continuing without it.")
        return None


# ---------------------------------------------------------------------------
# Exports: TXT / JSON / CSV - never contain terminal color codes
# ---------------------------------------------------------------------------


def render_export(
    fmt: str,
    results: dict[str, list[NameEntry]],
    generated_at: str | None = None,
) -> str:
    generated = generated_at or utc_now_iso()
    if fmt == "json":
        payload = {
            "generated_at": generated,
            "tool": f"ct-monitor/{__version__}",
            "sources": sorted({e.source for entries in results.values() for e in entries})
            or [DEFAULT_SOURCE],
            "disclaimer": DISCLAIMER,
            "results": {
                domain: {
                    "count": len(entries),
                    "names": [
                        {
                            "name": e.name,
                            "wildcard": e.wildcard,
                            "issuer": e.issuer,
                            "not_before": e.not_before,
                            "not_after": e.not_after,
                            "cert_id": e.cert_id,
                            "sha256": e.sha256,
                            "source": e.source,
                            "certs": e.certs,
                            "observed_at": e.observed_at,
                        }
                        for e in entries
                    ],
                }
                for domain, entries in results.items()
            },
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(
            [
                "domain",
                "name",
                "wildcard",
                "issuer",
                "not_before",
                "not_after",
                "cert_id",
                "sha256",
                "source",
                "certs",
                "observed_at",
            ]
        )
        for domain, entries in results.items():
            for e in entries:
                writer.writerow(
                    [
                        domain,
                        e.name,
                        "true" if e.wildcard else "false",
                        e.issuer or "",
                        e.not_before or "",
                        e.not_after or "",
                        e.cert_id or "",
                        e.sha256 or "",
                        e.source,
                        e.certs,
                        e.observed_at,
                    ]
                )
        return buffer.getvalue()

    # html - self-contained report, all values escaped, no external assets
    if fmt == "html":
        esc = html.escape
        headers = (
            "Name", "Wildcard", "Issuer", "Valid from", "Valid until",
            "Certs", "ID", "Source", "Observed",
        )
        parts = [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" '
            'content="width=device-width, initial-scale=1">',
            "<title>ct_monitor export</title>",
            "<style>",
            "body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}",
            "h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}",
            "table{border-collapse:collapse;width:100%;font-size:.9rem;}",
            "th,td{border:1px solid #ccc;padding:.35rem .6rem;"
            "text-align:left;}",
            "th{background:#f4f6f8;}",
            ".meta{color:#555;font-size:.85rem;}",
            "</style>",
            "</head>",
            "<body>",
            "<h1>ct_monitor export</h1>",
            f'<p class="meta">Generated: {esc(generated)} &middot; '
            f"Tool: ct-monitor/{__version__}</p>",
            f'<p class="meta">{esc(DISCLAIMER)}</p>',
        ]
        for domain, entries in results.items():
            sources = sorted({e.source for e in entries}) or [DEFAULT_SOURCE]
            parts.append(
                f"<h2>{esc(domain)} ({len(entries)} names; "
                f"source: {esc(', '.join(sources))})</h2>"
            )
            parts.append("<table><thead><tr>")
            parts.extend(f"<th>{esc(h)}</th>" for h in headers)
            parts.append("</tr></thead><tbody>")
            for e in entries:
                ident = e.cert_id or (
                    e.sha256[:12] + "..." if e.sha256 else "-"
                )
                cells = (
                    e.name,
                    "yes" if e.wildcard else "-",
                    e.issuer or "-",
                    date_part(e.not_before),
                    date_part(e.not_after),
                    str(e.certs),
                    ident,
                    e.source,
                    format_observed(e.observed_at),
                )
                parts.append(
                    "<tr>"
                    + "".join(f"<td>{esc(str(c))}</td>" for c in cells)
                    + "</tr>"
                )
            parts.append("</tbody></table>")
        parts.append("<hr>")
        parts.append(
            '<p class="meta">'
            + "<br>".join(esc(link) for link in LINKS)
            + "</p>"
        )
        parts.append("</body></html>")
        return "\n".join(parts) + "\n"

    # txt
    lines: list[str] = [
        "# ct_monitor export",
        f"# generated: {generated}",
        f"# {DISCLAIMER}",
        "",
    ]
    for domain, entries in results.items():
        sources = sorted({e.source for e in entries}) or [DEFAULT_SOURCE]
        lines.append(f"## {domain} ({len(entries)} names; "
                     f"source: {', '.join(sources)})")
        for e in entries:
            lines.append(
                f"{e.name} [wildcard]" if e.wildcard else e.name
            )
        lines.append("")
    return "\n".join(lines)


def export_results(
    results: dict[str, list[NameEntry]],
    fmt: str,
    path_str: str,
    ui: "UI",
) -> None:
    total = sum(len(entries) for entries in results.values())
    text = render_export(fmt, results)
    if path_str == "-":
        # Pure-data export on stdout (all UI chatter goes to stderr when
        # -o - is used, so `... -o - --format json | jq` works cleanly).
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        ui.success(
            f"Exported {total} name(s) across {len(results)} domain(s) "
            f"to stdout (format: {fmt})"
        )
        return
    path = validate_output_path(path_str)
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise CTError(f"could not write output file {path}: {exc}") from exc
    ui.success(
        f"Exported {total} name(s) across {len(results)} domain(s) "
        f"to {path} (format: {fmt})"
    )


def resolve_format(args: argparse.Namespace) -> str:
    if getattr(args, "format", None):
        return args.format
    if getattr(args, "output", None):
        ext = Path(args.output).suffix.lower().lstrip(".")
        if ext in OUTPUT_FORMATS:
            return ext
    return "txt"


def append_jsonl(path_str: str, payload: dict) -> None:
    """Append one JSON line to a local audit log (creates parent dirs)."""
    path = Path(path_str)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError as exc:
        raise CTError(f"cannot write log file {path}: {exc}") from exc


def _log_new_names(
    args: argparse.Namespace, domain: str, entries: Sequence[NameEntry]
) -> None:
    """Write each newly discovered name to the --log JSONL file."""
    log_path = getattr(args, "log", None)
    if not log_path:
        return
    for entry in entries:
        append_jsonl(
            log_path,
            {
                "ts": utc_now_iso(),
                "event": "new_name",
                "tool": f"ct-monitor/{__version__}",
                "domain": domain,
                "name": entry.name,
                "wildcard": entry.wildcard,
                "source": entry.source,
                "certs": entry.certs,
            },
        )


# ---------------------------------------------------------------------------
# UI: Rich (optional) with a plain-text fallback
# ---------------------------------------------------------------------------


class PlainUI:
    """Plain-text UI. Writes to explicit streams (easy to test)."""

    def __init__(
        self,
        enabled: bool = True,
        out: TextIO | None = None,
        err: TextIO | None = None,
    ) -> None:
        self.enabled = enabled
        self.out: TextIO = out if out is not None else sys.stdout
        self.err: TextIO = err if err is not None else sys.stderr

    # -- colors -----------------------------------------------------------

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def _print(self, text: str = "") -> None:
        print(text, file=self.out)

    # -- messages ---------------------------------------------------------

    def banner(self, version: str) -> None:
        rule = "=" * 62
        self._print(self._c("36", rule))
        self._print(self._c("1", "  C T   M O N I T O R"))
        self._print(
            self._c("2", "  Passive Certificate Transparency Monitor "
                         f"v{version}")
        )
        self._print(self._c("36", rule))

    def footer(self) -> None:
        self._print()
        self._print(self._c("2", "-" * 62))
        for line in textwrap.wrap(DISCLAIMER, width=62):
            self._print(self._c("2", line))
        for link in LINKS:  # printed exactly as specified
            self._print(link)

    def info(self, message: str) -> None:
        self._print(f"{self._c('36', '[*]')} {message}")

    def success(self, message: str) -> None:
        self._print(f"{self._c('32', '[+]')} {message}")

    def warn(self, message: str) -> None:
        self._print(f"{self._c('33', '[!]')} {message}")

    def error(self, message: str) -> None:
        print(f"{self._c('31', '[-]')} {message}", file=self.err)

    def note(self, message: str) -> None:
        self._print(self._c("2", message))

    def disclaimer(self) -> None:
        for line in textwrap.wrap(DISCLAIMER, width=62):
            self.note(line)

    # -- structured output -------------------------------------------------

    def records_table(
        self,
        domain: str,
        entries: Sequence[NameEntry],
        *,
        new: bool = False,
    ) -> None:
        headers = (
            "Name",
            "W",
            "Issuer",
            "Valid from",
            "Valid until",
            "Certs",
            "ID",
        )

        def cells_for(e: NameEntry) -> list[tuple[str, str]]:
            name_color = "32" if new else ("33" if e.wildcard else "")
            ident = e.cert_id or (e.sha256[:12] if e.sha256 else "-")
            return [
                (e.name, name_color),
                ("*" if e.wildcard else "-", "33" if e.wildcard else ""),
                (short(issuer_label(e.issuer), 24), ""),
                (date_part(e.not_before), ""),
                (date_part(e.not_after), ""),
                (str(e.certs), ""),
                (ident, ""),
            ]

        rows = [cells_for(e) for e in entries]
        widths = [
            max([len(h)] + [len(row[i][0]) for row in rows])
            for i, h in enumerate(headers)
        ]
        self._print()
        self._print(self._c("1;36", f"  {domain}"))
        self._print(
            self._c("36", "  " + "  ".join(
                h.ljust(w) for h, w in zip(headers, widths)
            ))
        )
        self._print(self._c("2", "  " + "  ".join("-" * w for w in widths)))
        for row in rows:
            self._print("  " + "  ".join(
                (self._c(color, text.ljust(w)) if color else text.ljust(w))
                for (text, color), w in zip(row, widths)
            ).rstrip())
        if entries:
            source = entries[0].source
            observed = format_observed(
                max(e.observed_at for e in entries)
            )
            wildcard_note = (
                "  |  * = wildcard" if any(e.wildcard for e in entries) else ""
            )
            self._print(
                self._c(
                    "2",
                    f"  Source: {source}  |  Observed: {observed}"
                    + ("  |  green = new" if new else "")
                    + wildcard_note,
                )
            )

    def simple_table(
        self,
        title: str,
        headers: Sequence[str],
        rows: Sequence[Sequence[str]],
    ) -> None:
        widths = [
            max([len(h)] + [len(str(row[i])) for row in rows])
            for i, h in enumerate(headers)
        ]
        self._print()
        self._print(self._c("1;36", f"  {title}"))
        self._print(self._c("36", "  " + "  ".join(
            h.ljust(w) for h, w in zip(headers, widths)
        )))
        self._print(self._c("2", "  " + "  ".join("-" * w for w in widths)))
        for row in rows:
            self._print("  " + "  ".join(
                str(cell).ljust(w) for cell, w in zip(row, widths)
            ).rstrip())

    def summary(self, title: str, lines: Sequence[tuple[str, str]]) -> None:
        self._print()
        self._print(self._c("1;36", f"  {title}"))
        self._print(self._c("36", "  " + "-" * 46))
        label_width = max((len(k) for k, _ in lines), default=0)
        for key, value in lines:
            self._print(
                f"  {self._c('1', key.ljust(label_width))}  {value}"
            )

    def expiry_table(self, rows: Sequence[dict], days: int) -> None:
        headers = ("Domain", "Name", "Expires", "Days", "Issuer")

        def cells_for(row: dict) -> list[tuple[str, str]]:
            left = int(row["days_left"])
            urgency = "31" if left <= 7 else ("33" if left <= 30 else "")
            return [
                (str(row["domain"]), ""),
                (str(row["name"]), "33" if row["wildcard"] else ""),
                (str(row["not_after"])[:10], ""),
                (str(left), urgency),
                (short(issuer_label(row.get("issuer")), 24), ""),
            ]

        cells_rows = [cells_for(row) for row in rows]
        widths = [
            max([len(h)] + [len(row[i][0]) for row in cells_rows])
            for i, h in enumerate(headers)
        ]
        self._print()
        self._print(self._c("1;36", "  Expiring certificates"))
        self._print(
            self._c("36", "  " + "  ".join(
                h.ljust(w) for h, w in zip(headers, widths)
            ))
        )
        self._print(self._c("2", "  " + "  ".join("-" * w for w in widths)))
        for row in cells_rows:
            self._print("  " + "  ".join(
                (self._c(color, text.ljust(w)) if color else text.ljust(w))
                for (text, color), w in zip(row, widths)
            ).rstrip())
        self._print(
            self._c(
                "2",
                f"  Window: next {days} day(s)  |  red <= 7 days, "
                "amber <= 30 days, negative = already expired",
            )
        )


class RichUI:
    """Rich-based UI: panels, tables, tasteful dark-terminal colors."""

    def __init__(self, no_color: bool = False, to_stderr: bool = False) -> None:
        self.no_color = no_color
        # With `-o -` the normal output stream moves to stderr so stdout
        # carries only the exported data.
        stream = sys.stderr if to_stderr else None
        self.console = Console(
            no_color=no_color, highlight=False, soft_wrap=False, file=stream
        )
        self.err_console = Console(
            no_color=no_color, highlight=False, soft_wrap=False, stderr=True
        )

    def banner(self, version: str) -> None:
        body = Text(justify="center")
        body.append("C T   M O N I T O R\n", style="bold cyan")
        body.append("Passive Certificate Transparency Monitor", style="dim")
        self.console.print(
            Panel(
                body,
                title=f"ct_monitor v{version}",
                border_style="cyan",
            )
        )

    def footer(self) -> None:
        body = Text()
        body.append(DISCLAIMER + "\n\n", style="dim")
        for index, link in enumerate(LINKS):
            body.append(link, style="bold")
            if index != len(LINKS) - 1:
                body.append("\n")
        self.console.print(Panel(body, title="notes & links",
                                 border_style="dim", title_align="left"))

    def info(self, message: str) -> None:
        text = Text()
        text.append("[*] ", style="cyan")
        text.append(message)
        self.console.print(text)

    def success(self, message: str) -> None:
        text = Text()
        text.append("[+] ", style="bold green")
        text.append(message, style="bold green")
        self.console.print(text)

    def warn(self, message: str) -> None:
        text = Text()
        text.append("[!] ", style="bold yellow")
        text.append(message, style="yellow")
        self.console.print(text)

    def error(self, message: str) -> None:
        text = Text()
        text.append("[-] ", style="bold red")
        text.append(message, style="red")
        self.err_console.print(text)

    def note(self, message: str) -> None:
        self.console.print(Text(message, style="dim"))

    def disclaimer(self) -> None:
        self.console.print(Text(DISCLAIMER, style="dim"))

    def records_table(
        self,
        domain: str,
        entries: Sequence[NameEntry],
        *,
        new: bool = False,
    ) -> None:
        table = Table(
            title=domain,
            title_style="bold cyan",
            box=rich_box.SIMPLE_HEAVY,
            header_style="bold cyan",
            border_style="grey42",
            show_lines=False,
        )
        # Names may fold on very narrow terminals (accepted); the date
        # columns are pinned with no_wrap so validity digits never break.
        table.add_column("Name", overflow="fold")
        table.add_column("W", justify="center", no_wrap=True)
        table.add_column(
            "Issuer", no_wrap=True, max_width=16, overflow="ellipsis"
        )
        table.add_column("Valid from", no_wrap=True)
        table.add_column("Valid until", no_wrap=True)
        table.add_column("Certs", justify="right")
        table.add_column("ID")

        for e in entries:
            name_style = (
                "bold green" if new else ("bold yellow" if e.wildcard else "")
            )
            ident = e.cert_id or (e.sha256[:12] if e.sha256 else "-")
            table.add_row(
                Text(e.name, style=name_style),
                Text(
                    "*" if e.wildcard else "-",
                    style="bold yellow" if e.wildcard else "dim",
                ),
                issuer_label(e.issuer),
                date_part(e.not_before),
                date_part(e.not_after),
                str(e.certs),
                Text(ident, style="dim"),
            )

        if entries:
            observed = format_observed(max(e.observed_at for e in entries))
            wildcard_note = (
                "  |  * = wildcard" if any(e.wildcard for e in entries) else ""
            )
            table.caption = (
                f"Source: {entries[0].source}  |  Observed: {observed}"
                + ("  |  green = new" if new else "")
                + wildcard_note
            )
            table.caption_style = "dim"
        self.console.print(table)

    def simple_table(
        self,
        title: str,
        headers: Sequence[str],
        rows: Sequence[Sequence[str]],
    ) -> None:
        table = Table(
            title=title,
            title_style="bold cyan",
            box=rich_box.SIMPLE_HEAVY,
            header_style="bold cyan",
            border_style="grey42",
        )
        for header in headers:
            table.add_column(header)
        for row in rows:
            table.add_row(*[str(cell) for cell in row])
        self.console.print(table)

    def summary(self, title: str, lines: Sequence[tuple[str, str]]) -> None:
        body = Text()
        for index, (key, value) in enumerate(lines):
            if index:
                body.append("\n")
            body.append(f"{key}: ", style="bold cyan")
            body.append(value)
        self.console.print(
            Panel(
                body,
                title=title,
                title_align="left",
                border_style="cyan",
            )
        )

    def expiry_table(self, rows: Sequence[dict], days: int) -> None:
        table = Table(
            title="Expiring certificates",
            title_style="bold cyan",
            box=rich_box.SIMPLE_HEAVY,
            header_style="bold cyan",
            border_style="grey42",
        )
        table.add_column("Domain")
        table.add_column("Name")
        table.add_column("Expires", no_wrap=True)
        table.add_column("Days", justify="right", no_wrap=True)
        table.add_column(
            "Issuer", no_wrap=True, max_width=16, overflow="ellipsis"
        )
        for row in rows:
            left = int(row["days_left"])
            urgency = "bold red" if left <= 7 else (
                "bold yellow" if left <= 30 else ""
            )
            table.add_row(
                str(row["domain"]),
                Text(
                    str(row["name"]),
                    style="bold yellow" if row["wildcard"] else "",
                ),
                str(row["not_after"])[:10],
                Text(str(left), style=urgency),
                issuer_label(row.get("issuer")),
            )
        table.caption = (
            f"Window: next {days} day(s)  |  red <= 7 days, "
            "amber <= 30 days, negative = already expired"
        )
        table.caption_style = "dim"
        self.console.print(table)


def make_ui(no_color_flag: bool, to_stderr: bool = False) -> PlainUI | RichUI:
    """Choose Rich when available; disable colors on request/env/redirect."""
    disabled = no_color_flag or ("NO_COLOR" in os.environ)
    if RICH_AVAILABLE:
        return RichUI(no_color=disabled, to_stderr=to_stderr)
    term_ok = (
        sys.stdout.isatty()
        and os.environ.get("TERM", "") != "dumb"
        and not disabled
    )
    return PlainUI(enabled=term_ok, out=sys.stderr if to_stderr else None)


def stdout_export_requested(argv: Sequence[str]) -> bool:
    """True when the CLI asks to export to stdout via `-o -`."""
    items = list(argv)
    for index, token in enumerate(items):
        if token.startswith("--output="):
            if token.split("=", 1)[1] == "-":
                return True
        elif token in ("-o", "--output") and index + 1 < len(items):
            if items[index + 1] == "-":
                return True
    return False


# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------


def interval_arg(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"interval must be an integer number of seconds, got {raw!r}"
        ) from None
    if value < MIN_INTERVAL:
        raise argparse.ArgumentTypeError(
            f"interval must be at least {MIN_INTERVAL} seconds to avoid "
            f"hammering public CT services (got {value})"
        )
    return value


def timeout_arg(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"timeout must be a number of seconds, got {raw!r}"
        ) from None
    if value <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than 0")
    return value


def retries_arg(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"retries must be an integer, got {raw!r}"
        ) from None
    if not 0 <= value <= 10:
        raise argparse.ArgumentTypeError("retries must be between 0 and 10")
    return value


def max_cycles_arg(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"max-cycles must be an integer, got {raw!r}"
        ) from None
    if value < 1:
        raise argparse.ArgumentTypeError("max-cycles must be >= 1")
    return value


def grep_arg(raw: str) -> str:
    """Validate a --grep regular expression at parse time."""
    try:
        re.compile(raw)
    except re.error as exc:
        raise argparse.ArgumentTypeError(
            f"invalid --grep pattern: {exc}"
        ) from None
    return raw


def sha256_arg(raw: str) -> str:
    """Validate a SHA-256 fingerprint (64 hex characters)."""
    value = raw.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError(
            "sha256 must be exactly 64 hexadecimal characters"
        )
    return value


def cert_id_arg(raw: str) -> int:
    """Validate a crt.sh certificate id (positive integer)."""
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"certificate id must be a positive integer, got {raw!r}"
        ) from None
    if value <= 0:
        raise argparse.ArgumentTypeError("certificate id must be > 0")
    return value


def days_arg(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"days must be an integer, got {raw!r}"
        ) from None
    if not 0 <= value <= 3650:
        raise argparse.ArgumentTypeError("days must be between 0 and 3650")
    return value


def period_arg(raw: str) -> str:
    """Parse a look-back period like 7d / 24h / 30m / 2w into an ISO cutoff."""
    match = re.fullmatch(r"(\d+)\s*([smhdw]?)", raw.strip().lower())
    if not match:
        raise argparse.ArgumentTypeError(
            f"invalid period {raw!r} (use e.g. 7d, 24h, 30m, 2w; "
            "m = minutes, bare number = days)"
        )
    amount = int(match.group(1))
    if amount <= 0:
        raise argparse.ArgumentTypeError("period must be greater than 0")
    unit = match.group(2) or "d"
    seconds = amount * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return cutoff.isoformat(timespec="seconds")


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    """Allow the classic `ct_monitor.py example.com` form (implicit scan)."""
    items = list(argv)
    if not items:
        return items
    first = items[0]
    if first in COMMANDS or first in {"-h", "--help", "--version"}:
        return items
    return ["scan", *items]


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--no-color",
        action="store_true",
        help="disable colors (also honored: NO_COLOR and redirected output)",
    )
    common.add_argument(
        "--source",
        choices=sorted(SOURCES),
        default=DEFAULT_SOURCE,
        help=f"public CT source to query: crt.sh, certspotter, or auto "
             f"(default: {DEFAULT_SOURCE}; see the 'sources' command)",
    )
    common.add_argument(
        "--timeout",
        type=timeout_arg,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"per-request timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    common.add_argument(
        "--retries",
        type=retries_arg,
        default=DEFAULT_RETRIES,
        metavar="N",
        help="retries for transient network/rate-limit errors "
             f"(default: {DEFAULT_RETRIES})",
    )
    common.add_argument(
        "--no-history",
        action="store_true",
        help="disable the local SQLite history database",
    )
    common.add_argument(
        "--db",
        metavar="PATH",
        default=None,
        help="SQLite history path "
             "(default: ~/.local/share/ctmonitor/ctmonitor.db)",
    )

    parser = argparse.ArgumentParser(
        prog="ct_monitor.py",
        description=(
            "Passive Certificate Transparency (CT) monitor.\n"
            "Discovers certificate names for domains from public CT logs.\n"
            "No DNS brute forcing, port scanning, crawling, or other active\n"
            "reconnaissance is performed."
        ),
        epilog=(
            "commands:\n"
            "  scan      scan domains once for CT names (default)\n"
            "  watch     poll and report only newly observed names\n"
            "  history   view locally stored observations\n"
            "  export    export stored history to txt/json/csv\n"
            "  diff      compare a fresh scan against a snapshot/history\n"
            "  lookup    fetch one certificate by SHA-256 fingerprint\n"
            "  expiry    show history certificates expiring soon\n"
            "  stats     summary statistics for local history\n"
            "  sources   list available public CT sources\n"
            "\n"
            "examples:\n"
            "  python3 ct_monitor.py example.com\n"
            "  python3 ct_monitor.py scan example.com other.com\n"
            "  python3 ct_monitor.py scan --domains-file domains.txt\n"
            "  python3 ct_monitor.py watch example.com --interval 300\n"
            "  python3 ct_monitor.py example.com --watch --interval 300\n"
            "  python3 ct_monitor.py watch example.com --once --fail-on-new\n"
            "  python3 ct_monitor.py scan example.com --grep '^api'\n"
            "  python3 ct_monitor.py scan example.com -o - --format json\n"
            "  python3 ct_monitor.py history example.com --since 7d\n"
            "  python3 ct_monitor.py expiry --days 30\n"
            "  python3 ct_monitor.py stats\n"
            "  python3 ct_monitor.py lookup --sha256 <64-hex-chars>\n"
            "  python3 ct_monitor.py export example.com -o - -f json\n"
            "  python3 ct_monitor.py diff example.com --against snap.json\n"
            "  python3 ct_monitor.py diff example.com --fail-on-diff\n"
            "  python3 ct_monitor.py scan example.com --valid-only\n"
            "  python3 ct_monitor.py watch example.com --once --log new.jsonl\n"
            "  python3 ct_monitor.py lookup --id 123456\n"
            "  python3 ct_monitor.py scan example.com --source auto\n"
            "  python3 ct_monitor.py scan example.com --exclude '^test\\.'\n"
            "  python3 ct_monitor.py watch example.com --max-cycles 3 "
            "--fail-on-new\n"
            "  python3 ct_monitor.py history --prune 90d --dry-run\n"
            "  python3 ct_monitor.py scan example.com -o report.html\n"
            "\n"
            "exit codes: 0 ok, 1 error, 2 usage, 10 new names/differences "
            "found (watch --once/--max-cycles --fail-on-new, "
            "diff --fail-on-diff), 130 interrupted\n"
            "\n"
            f"{DISCLAIMER}\n"
            "\n"
            "links:\n" + "\n".join(f"  {link}" for link in LINKS)
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", metavar="{scan,watch,...}")

    p_scan = sub.add_parser(
        "scan",
        parents=[common],
        help="scan domains once for CT names (default command)",
        description="Scan domains once and show discovered certificate "
                    "names with certificate details.",
    )
    p_scan.add_argument(
        "domains", nargs="*", metavar="DOMAIN", type=domain_arg,
        help="one or more domains (e.g. example.com)",
    )
    p_scan.add_argument(
        "--domains-file", "-F", metavar="FILE", default=None,
        help="read domains from FILE (one per line, '#' comments allowed)",
    )
    p_scan.add_argument(
        "-o", "--output", metavar="FILE", default=None,
        help="export results to FILE; format inferred from the extension "
             "unless --format is given",
    )
    p_scan.add_argument(
        "-f", "--format", choices=OUTPUT_FORMATS, default=None,
        help="export format: txt, json, or csv (default: txt)",
    )
    p_scan.add_argument(
        "-w", "--watch", action="store_true",
        help="keep polling instead of exiting (same as the watch command)",
    )
    p_scan.add_argument(
        "-i", "--interval", type=interval_arg, default=DEFAULT_INTERVAL,
        metavar="SECONDS",
        help=f"poll interval for --watch (default: {DEFAULT_INTERVAL}, "
             f"minimum: {MIN_INTERVAL})",
    )
    p_scan.add_argument(
        "--grep", type=grep_arg, default=None, metavar="REGEX",
        help="only show names matching this regular expression "
             "(case-insensitive)",
    )
    p_scan.add_argument(
        "--exclude", type=grep_arg, default=None, metavar="REGEX",
        help="hide names matching this regular expression "
             "(case-insensitive)",
    )
    p_scan.add_argument(
        "--valid-only", action="store_true",
        help="only names on certificates inside their validity window "
             "(records with unknown dates are kept)",
    )

    p_watch = sub.add_parser(
        "watch",
        parents=[common],
        help="poll periodically; report only newly observed names",
        description="Poll CT logs periodically. The first cycle establishes "
                    "a baseline; later cycles report only new names. With "
                    "local history enabled, the baseline persists across "
                    "restarts.",
    )
    p_watch.add_argument(
        "domains", nargs="*", metavar="DOMAIN", type=domain_arg,
        help="one or more domains to watch",
    )
    p_watch.add_argument(
        "--domains-file", "-F", metavar="FILE", default=None,
        help="read domains from FILE (one per line, '#' comments allowed)",
    )
    p_watch.add_argument(
        "-i", "--interval", type=interval_arg, default=DEFAULT_INTERVAL,
        metavar="SECONDS",
        help=f"poll interval in seconds (default: {DEFAULT_INTERVAL}, "
             f"minimum: {MIN_INTERVAL})",
    )
    p_watch.add_argument(
        "-o", "--output", metavar="FILE", default=None,
        help="re-export the cumulative result whenever new names appear",
    )
    p_watch.add_argument(
        "-f", "--format", choices=OUTPUT_FORMATS, default=None,
        help="export format: txt, json, or csv (default: txt)",
    )
    p_watch.add_argument(
        "--grep", type=grep_arg, default=None, metavar="REGEX",
        help="only track names matching this regular expression "
             "(case-insensitive)",
    )
    p_watch.add_argument(
        "--exclude", type=grep_arg, default=None, metavar="REGEX",
        help="hide names matching this regular expression "
             "(case-insensitive)",
    )
    p_watch.add_argument(
        "--once", action="store_true",
        help="check exactly once and exit instead of looping "
             "(baseline if history is empty, otherwise report new names)",
    )
    p_watch.add_argument(
        "--fail-on-new", action="store_true",
        help="with --once: exit with code 10 when new names are found "
             "(for scripts/CI)",
    )
    p_watch.add_argument(
        "--valid-only", action="store_true",
        help="only names on certificates inside their validity window "
             "(records with unknown dates are kept)",
    )
    p_watch.add_argument(
        "--log", metavar="FILE", default=None,
        help="append newly discovered names to FILE as JSON lines "
             "(local audit log)",
    )
    p_watch.add_argument(
        "--max-cycles", type=max_cycles_arg, default=0, metavar="N",
        help="stop after N polling cycles (the baseline counts as one); "
             "pairs with --fail-on-new for bounded CI runs "
             "(default: run until interrupted)",
    )

    p_history = sub.add_parser(
        "history",
        parents=[common],
        help="view locally stored observations",
        description="Show domains and names recorded in the local SQLite "
                    "history database.",
    )
    p_history.add_argument(
        "domains", nargs="*", metavar="DOMAIN", type=domain_arg,
        help="domains to show (default: overview of all tracked domains)",
    )
    p_history.add_argument(
        "--limit", type=int, default=200, metavar="N",
        help="maximum names to show per domain (default: 200)",
    )
    p_history.add_argument(
        "--since", type=period_arg, default=None, metavar="PERIOD",
        help="only names first seen within this period "
             "(e.g. 7d, 24h, 30m, 2w; bare number = days)",
    )
    p_history.add_argument(
        "--prune", type=period_arg, default=None, metavar="PERIOD",
        help="delete observations not seen within this period "
             "(e.g. 90d) before displaying",
    )
    p_history.add_argument(
        "--dry-run", action="store_true",
        help="with --prune: report what would be deleted without deleting",
    )

    p_export = sub.add_parser(
        "export",
        parents=[common],
        help="export stored history to a file",
        description="Export names from the local SQLite history to "
                    "txt, json, or csv.",
    )
    p_export.add_argument(
        "domains", nargs="*", metavar="DOMAIN", type=domain_arg,
        help="domains to export (default: all tracked domains)",
    )
    p_export.add_argument(
        "-o", "--output", metavar="FILE", required=True,
        help="output file (required); use '-' to write to stdout",
    )
    p_export.add_argument(
        "-f", "--format", choices=OUTPUT_FORMATS, default=None,
        help="export format (default: inferred from extension, else txt)",
    )

    p_diff = sub.add_parser(
        "diff",
        parents=[common],
        help="compare a fresh scan against a snapshot or history",
        description="Scan domains and compare the names found against a "
                    "previous export file (--against) or the local history. "
                    "'gone' means present in the baseline but not returned "
                    "by this scan - CT query results can vary between "
                    "runs.",
    )
    p_diff.add_argument(
        "domains", nargs="*", metavar="DOMAIN", type=domain_arg,
        help="one or more domains to compare",
    )
    p_diff.add_argument(
        "--domains-file", "-F", metavar="FILE", default=None,
        help="read domains from FILE (one per line, '#' comments allowed)",
    )
    p_diff.add_argument(
        "--against", metavar="FILE", default=None,
        help="baseline export file (json, csv, or txt); "
             "default: local history",
    )
    p_diff.add_argument(
        "--fail-on-diff", action="store_true",
        help="exit with code 10 when differences are found",
    )
    p_diff.add_argument(
        "--valid-only", action="store_true",
        help="only names on certificates inside their validity window "
             "(records with unknown dates are kept)",
    )

    p_lookup = sub.add_parser(
        "lookup",
        parents=[common],
        help="look up one certificate by SHA-256 fingerprint",
        description="Fetch a single certificate from the CT source by its "
                    "SHA-256 fingerprint and show all of its names plus "
                    "certificate details.",
    )
    lookup_target = p_lookup.add_mutually_exclusive_group(required=True)
    lookup_target.add_argument(
        "--sha256", type=sha256_arg, metavar="HEX",
        help="certificate SHA-256 fingerprint (64 hex characters)",
    )
    lookup_target.add_argument(
        "--id", type=cert_id_arg, metavar="N",
        help="crt.sh certificate id (positive integer)",
    )

    p_expiry = sub.add_parser(
        "expiry",
        parents=[common],
        help="show history certificates expiring soon",
        description="List certificates recorded in the local history that "
                    "expire (or have expired) within N days, most urgent "
                    "first.",
    )
    p_expiry.add_argument(
        "domains", nargs="*", metavar="DOMAIN", type=domain_arg,
        help="restrict to these domains (default: all tracked domains)",
    )
    p_expiry.add_argument(
        "--days", type=days_arg, default=30, metavar="N",
        help="look-ahead window in days (default: 30)",
    )

    sub.add_parser(
        "stats",
        parents=[common],
        help="summary statistics for local history",
        description="Show totals and recent additions from the local "
                    "SQLite history database.",
    )

    sub.add_parser(
        "sources",
        parents=[common],
        help="list available public CT sources",
        description="List the registered public CT sources.",
    )
    return parser


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _fetch_domains(
    domains: Sequence[str],
    source: CTSource,
    args: argparse.Namespace,
    ui: "UI",
) -> tuple[dict[str, list[NameEntry]], int]:
    """Fetch+aggregate each domain sequentially. Returns (results, failures)."""
    results: dict[str, list[NameEntry]] = {}
    failures = 0
    for index, domain in enumerate(domains):
        if index:
            time.sleep(QUERY_PAUSE_SECONDS)
        ui.info(f"Querying {source.name} for: {domain}")
        try:
            records = source.fetch(
                domain,
                timeout=args.timeout,
                retries=args.retries,
                ui=ui,
            )
        except CTError as exc:
            ui.error(f"{domain}: {exc}")
            failures += 1
            continue
        if getattr(args, "valid_only", False):
            records = [
                r for r in records if record_is_currently_valid(r)
            ]
        entries = aggregate_names(records, domain)
        grep = getattr(args, "grep", None)
        if grep:
            rx = re.compile(grep, re.IGNORECASE)
            entries = [e for e in entries if rx.search(e.name)]
        exclude = getattr(args, "exclude", None)
        if exclude:
            rx = re.compile(exclude, re.IGNORECASE)
            entries = [e for e in entries if not rx.search(e.name)]
        results[domain] = entries
    return results, failures


def _print_results(
    results: dict[str, list[NameEntry]],
    ui: "UI",
    *,
    new: bool = False,
    grep: str | None = None,
    exclude: str | None = None,
) -> None:
    for domain, entries in results.items():
        if not entries:
            if grep and exclude:
                ui.info(
                    f"{domain}: no names left after --grep/--exclude filters"
                )
            elif grep:
                ui.info(
                    f"{domain}: no certificate names matched --grep "
                    f"{grep!r}"
                )
            elif exclude:
                ui.info(
                    f"{domain}: every certificate name was excluded by "
                    f"--exclude {exclude!r}"
                )
            else:
                ui.warn(
                    f"No certificate names found for {domain} in public CT "
                    "records."
                )
            continue
        ui.records_table(domain, entries, new=new)


def _sources_label(
    results: dict[str, list[NameEntry]], fallback: str
) -> str:
    """Actual sources that produced the records (auto may fall back)."""
    served = sorted({e.source for entries in results.values() for e in entries})
    return ", ".join(served) if served else fallback


def _summary_lines(
    results: dict[str, list[NameEntry]], source_name: str
) -> list[tuple[str, str]]:
    total = sum(len(entries) for entries in results.values())
    wildcards = sum(
        1 for entries in results.values() for e in entries if e.wildcard
    )
    observed = max(
        (e.observed_at for entries in results.values() for e in entries),
        default=None,
    )
    lines: list[tuple[str, str]] = [
        ("Source", source_name),
        ("Observed", format_observed(observed)),
        ("Domains", str(len(results))),
        ("Names", f"{total} ({wildcards} wildcard)"),
    ]
    for domain, entries in results.items():
        wc = sum(1 for e in entries if e.wildcard)
        lines.append((domain, f"{len(entries)} names ({wc} wildcard)"))
    return lines


def cmd_scan(args: argparse.Namespace, ui: "UI") -> int:
    domains = collect_domains(args)
    source = get_source(args.source)
    fmt = resolve_format(args)
    if args.output:
        validate_output_path(args.output)  # fail fast on bad paths

    results, failures = _fetch_domains(domains, source, args, ui)
    if not results:
        raise CTError("all lookups failed - no results to show")

    _print_results(
        results,
        ui,
        grep=getattr(args, "grep", None),
        exclude=getattr(args, "exclude", None),
    )
    ui.summary(
        "Scan summary",
        _summary_lines(results, _sources_label(results, source.name)),
    )

    db = open_history(args, ui, required=False)
    if db is not None:
        try:
            for domain, entries in results.items():
                db.record_entries(domain, entries)
        finally:
            db.close()

    if args.output:
        export_results(results, fmt, args.output, ui)
    return 1 if failures else 0


def cmd_watch_once(args: argparse.Namespace, ui: "UI") -> int:
    """Single scripted check for `watch --once`.

    Establishes a baseline when history is empty for a domain, otherwise
    reports only names not yet recorded. With --fail-on-new, exits with
    EXIT_NEW_NAMES (10) when anything new appeared - handy for cron/CI.
    """
    domains = collect_domains(args)
    source = get_source(args.source)
    fmt = resolve_format(args)
    if args.output and args.output != "-":
        validate_output_path(args.output)

    db = open_history(args, ui, required=False)
    try:
        known: dict[str, set[str]] = (
            {d: db.known_names(d) for d in domains}
            if db is not None
            else {d: set() for d in domains}
        )
        ui.info(
            f"Single check: {source.name} for {len(domains)} domain(s) ..."
        )
        results, failures = _fetch_domains(domains, source, args, ui)
        if not results:
            raise CTError("all lookups failed - no results to show")

        any_new = False
        for domain, entries in results.items():
            names = {e.name for e in entries}
            if not known[domain]:
                ui.success(
                    f"Baseline established: {domain}: {len(names)} name(s)."
                )
                ui.note(
                    "Run again later (or use full watch mode) to detect "
                    "new names."
                )
            else:
                new_names = names - known[domain]
                if new_names:
                    any_new = True
                    fresh = [e for e in entries if e.name in new_names]
                    ui.success(
                        f"{domain}: {len(new_names)} newly discovered "
                        "name(s):"
                    )
                    ui.records_table(domain, fresh, new=True)
                    _log_new_names(args, domain, fresh)
                else:
                    ui.info(
                        f"{domain}: no new names "
                        f"({len(known[domain])} tracked)."
                    )
            known[domain] = known[domain] | names
            if db is not None:
                db.record_entries(domain, entries)

        if args.output:
            export_results(results, fmt, args.output, ui)

        if any_new and getattr(args, "fail_on_new", False):
            return EXIT_NEW_NAMES
        return 1 if failures else 0
    finally:
        if db is not None:
            db.close()


def load_snapshot(path_str: str) -> dict[str, set[str]]:
    """Load domain -> names from a previous export (json, csv, or txt)."""
    path = Path(path_str)
    if not path.is_file():
        raise CTError(f"baseline file not found: {path_str}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CTError(f"cannot read baseline file {path_str}: {exc}") from exc

    out: dict[str, set[str]] = {}
    suffix = path.suffix.lower()

    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CTError(f"baseline file is not valid JSON: {exc}") from exc
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, dict):
            raise CTError("baseline JSON has no 'results' object")
        for domain, payload in results.items():
            names = payload.get("names") if isinstance(payload, dict) else None
            out[str(domain)] = {
                str(item.get("name"))
                for item in (names or [])
                if isinstance(item, dict) and item.get("name")
            }
        return out

    if suffix == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            domain = (row.get("domain") or "").strip()
            name = (row.get("name") or "").strip()
            if domain and name:
                out.setdefault(domain, set()).add(name)
        return out

    if suffix in {".html", ".htm"}:
        raise CTError(
            "HTML exports cannot be used as a diff baseline; "
            "re-export as json, csv, or txt"
        )

    # Plain-text export: '## domain (N names; ...)' sections.
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("## "):
            header = line[3:].split("(", 1)[0].strip()
            current = header or None
            if current:
                out.setdefault(current, set())
        elif current and line.strip() and not line.startswith("#"):
            out[current].add(line.strip())
    return out


def cmd_diff(args: argparse.Namespace, ui: "UI") -> int:
    """Compare a fresh scan against a snapshot file or the local history."""
    domains = collect_domains(args)
    source = get_source(args.source)

    if args.against:
        baseline = load_snapshot(args.against)
        ui.info(
            f"Diffing a fresh {source.name} scan against {args.against}"
        )
    else:
        db = open_history(args, ui, required=False)
        try:
            if db is not None:
                baseline = {d: db.known_names(d) for d in domains}
            else:
                baseline = {d: set() for d in domains}
                ui.warn(
                    "No history available; every name will count as added."
                )
        finally:
            if db is not None:
                db.close()

    results, failures = _fetch_domains(domains, source, args, ui)
    if not results:
        raise CTError("all lookups failed - no results to show")

    total_added = 0
    total_gone = 0
    any_diff = False
    for domain, entries in results.items():
        current = {e.name for e in entries}
        base = baseline.get(domain, set())
        if args.against is None and domain not in baseline:
            ui.warn(
                f"{domain}: not in the baseline; all {len(current)} "
                "name(s) count as added."
            )
        added = current - base
        gone = base - current
        total_added += len(added)
        total_gone += len(gone)
        if not added and not gone:
            ui.info(
                f"{domain}: no differences ({len(current)} name(s) match "
                "the baseline)."
            )
            continue
        any_diff = True
        rows = (
            [["added", name] for name in sorted(added)]
            + [["gone", name] for name in sorted(gone)]
        )
        ui.simple_table(f"Diff: {domain}", ["Change", "Name"], rows)

    ui.summary(
        "Diff summary",
        [
            ("Source", _sources_label(results, source.name)),
            ("Baseline", args.against or "local history"),
            ("Domains", str(len(results))),
            ("Added", str(total_added)),
            ("Gone (not seen this time)", str(total_gone)),
        ],
    )
    if any_diff and getattr(args, "fail_on_diff", False):
        return EXIT_NEW_NAMES
    return 1 if failures else 0


def cmd_lookup(args: argparse.Namespace, ui: "UI") -> int:
    """Look up a single certificate by SHA-256 fingerprint (passive)."""
    source = get_source(args.source)
    if isinstance(source, AutoSource):
        source = source.primary
    if not isinstance(source, CrtShSource):
        raise CTError(
            f"source {source.name!r} does not support fingerprint lookup"
        )
    if getattr(args, "id", None) is not None:
        ui.info(f"Looking up certificate id {args.id} on {source.name} ...")
        records = source.fetch_by_id(
            args.id, timeout=args.timeout, retries=args.retries, ui=ui
        )
        label = f"Certificate id {args.id}"
        target = ("Cert ID", str(args.id))
    else:
        ui.info(f"Looking up SHA-256 {args.sha256} on {source.name} ...")
        records = source.fetch_by_sha256(
            args.sha256, timeout=args.timeout, retries=args.retries, ui=ui
        )
        label = f"Certificate {args.sha256[:16]}\u2026"
        target = ("SHA-256", args.sha256)
    if not records:
        ui.warn("No certificate found in the public log.")
        return 0
    entries = aggregate_names(records, "")
    ui.records_table(label, entries)
    first = records[0]
    ui.summary(
        "Certificate details",
        [
            target,
            ("Issuer", first.issuer or "-"),
            ("Valid from", first.not_before or "-"),
            ("Valid until", first.not_after or "-"),
            ("Cert ID", first.cert_id or "-"),
            ("Names", str(len(entries))),
            ("Source", first.source),
            ("Observed", format_observed(first.observed_at)),
        ],
    )
    return 0


def cmd_expiry(args: argparse.Namespace, ui: "UI") -> int:
    """Show certificates from local history expiring within N days."""
    db = open_history(args, ui, required=True)
    assert db is not None
    try:
        domains = list(args.domains) if args.domains else None
        rows = db.expiring(args.days, domains)
        if not rows:
            scope = (
                f" for {', '.join(domains)}" if domains else ""
            )
            ui.info(
                f"No certificates in history expire within {args.days} "
                f"day(s){scope}."
            )
            return 0
        ui.expiry_table(rows, args.days)
        expired = sum(1 for row in rows if int(row["days_left"]) < 0)
        urgent = sum(
            1 for row in rows if 0 <= int(row["days_left"]) <= 7
        )
        ui.summary(
            "Expiry summary",
            [
                ("Window", f"next {args.days} day(s)"),
                ("Matches", str(len(rows))),
                ("Already expired", str(expired)),
                ("Expiring in <= 7 days", str(urgent)),
                (
                    "Most urgent",
                    f"{rows[0]['domain']} {rows[0]['name']} "
                    f"({rows[0]['days_left']} days)",
                ),
            ],
        )
        return 0
    finally:
        db.close()


def cmd_stats(args: argparse.Namespace, ui: "UI") -> int:
    """Summary statistics for the local history database."""
    db = open_history(args, ui, required=True)
    assert db is not None
    try:
        overview = db.domains_overview()
        if not overview:
            ui.warn("History is empty - run a scan or watch first.")
            return 0
        total_names = sum(int(row["names"]) for row in overview)
        wildcards = db.count_wildcards()
        first_seen = min(str(row["first_seen"]) for row in overview)
        last_seen = max(str(row["last_seen"]) for row in overview)
        week_ago = (
            datetime.now(timezone.utc) - timedelta(days=7)
        ).isoformat(timespec="seconds")
        recent_count = db.count_since(week_ago)
        ui.summary(
            "History statistics",
            [
                ("Domains", str(len(overview))),
                ("Names tracked", f"{total_names} ({wildcards} wildcard)"),
                ("First observation", format_observed(first_seen)),
                ("Last observation", format_observed(last_seen)),
                ("Added in last 7 days", str(recent_count)),
            ],
        )
        recent = db.recent_additions(week_ago, limit=15)
        if recent:
            ui.simple_table(
                "New in the last 7 days",
                ["Domain", "Name", "First seen"],
                [
                    [
                        row["domain"],
                        row["name"],
                        format_observed(row["first_seen"]),
                    ]
                    for row in recent
                ],
            )
        else:
            ui.note("No new names observed in the last 7 days.")
        issuers = db.issuer_counts(limit=5)
        if issuers:
            ui.simple_table(
                "Top issuers",
                ["Issuer", "Names"],
                [
                    [issuer_label(str(row["issuer"])), str(row["n"])]
                    for row in issuers
                ],
            )
        return 0
    finally:
        db.close()


def cmd_watch(args: argparse.Namespace, ui: "UI") -> int:
    if getattr(args, "fail_on_new", False) and not (
        getattr(args, "once", False) or getattr(args, "max_cycles", 0)
    ):
        raise CTError("--fail-on-new requires --once or --max-cycles")
    if getattr(args, "once", False):
        return cmd_watch_once(args, ui)
    max_cycles = int(getattr(args, "max_cycles", 0) or 0)
    domains = collect_domains(args)
    source = get_source(args.source)
    fmt = resolve_format(args)
    if args.output:
        validate_output_path(args.output)

    db = open_history(args, ui, required=False)
    known: dict[str, set[str]] = {}
    if db is not None:
        try:
            known = {d: db.known_names(d) for d in domains}
        finally:
            db.close()
    else:
        known = {d: set() for d in domains}

    cumulative: dict[str, dict[str, NameEntry]] = {d: {} for d in domains}
    first = True
    limit = f", max {max_cycles} cycle(s)" if max_cycles else ""
    ui.info(
        f"Watch mode: {source.name}, interval {args.interval}s, "
        f"{len(domains)} domain(s){limit}. Press Ctrl+C to stop."
    )

    cycle = 0
    any_new_seen = False
    try:
        while True:
            cycle += 1
            started = time.monotonic()
            try:
                results, failures = _fetch_domains(domains, source, args, ui)
            except KeyboardInterrupt:
                raise
            except CTError as exc:  # unexpected but non-fatal here
                ui.error(str(exc))
                results, failures = {}, len(domains)

            any_new_this_cycle = False
            if first:
                if not results:
                    # Every lookup failed; keep the baseline for a later try.
                    ui.warn("Baseline cycle produced no results; will retry.")
                for domain, entries in results.items():
                    names = {e.name for e in entries}
                    total = len(known[domain] | names)
                    if db is not None:
                        ui.success(
                            f"Baseline: {domain}: {len(names)} name(s) "
                            f"observed; {total} in history."
                        )
                    else:
                        ui.success(
                            f"Baseline: {domain}: {total} name(s). "
                            "Watching for new listings ..."
                        )
                    known[domain] = known[domain] | names
                    cumulative[domain] = {e.name: e for e in entries}
                if results:
                    first = False
            else:
                for domain, entries in results.items():
                    names = {e.name for e in entries}
                    new_names = names - known[domain]
                    cumulative[domain].update(
                        {e.name: e for e in entries}
                    )
                    if new_names:
                        any_new_this_cycle = True
                        fresh = [e for e in entries if e.name in new_names]
                        ui.success(
                            f"{domain}: {len(new_names)} newly discovered "
                            "name(s):"
                        )
                        ui.records_table(domain, fresh, new=True)
                        try:
                            _log_new_names(args, domain, fresh)
                        except CTError as exc:
                            ui.error(str(exc))
                    else:
                        ui.info(
                            f"{domain}: no new names "
                            f"({len(known[domain])} tracked)."
                        )
                    known[domain] = known[domain] | names

            if db is not None and results:
                for domain, entries in results.items():
                    db.record_entries(domain, entries)

            if (
                not first
                and args.output
                and any_new_this_cycle
                and failures < len(domains)
            ):
                # Re-export the cumulative result when new names appeared.
                exportable = {
                    d: list(entries.values())
                    for d, entries in cumulative.items()
                    if entries
                }
                if exportable:
                    try:
                        export_results(exportable, fmt, args.output, ui)
                    except CTError as exc:
                        ui.error(str(exc))

            any_new_seen = any_new_seen or any_new_this_cycle
            if max_cycles and cycle >= max_cycles:
                ui.success(f"Reached --max-cycles ({cycle} cycle(s)); stopping.")
                break
            elapsed = time.monotonic() - started
            sleep_for = max(5.0, args.interval - elapsed)
            ui.info(f"Next check in {int(sleep_for)}s ...")
            time.sleep(sleep_for)
    except KeyboardInterrupt:
        ui.success("Stopped by user.")
        for domain in domains:
            ui.info(f"{domain}: {len(known[domain])} unique name(s) tracked.")
        if db is not None:
            db.close()
        return 0

    for domain in domains:
        ui.info(f"{domain}: {len(known[domain])} unique name(s) tracked.")
    if db is not None:
        db.close()
    if any_new_seen and getattr(args, "fail_on_new", False):
        return EXIT_NEW_NAMES
    return 0


def cmd_history(args: argparse.Namespace, ui: "UI") -> int:
    if getattr(args, "dry_run", False) and not getattr(args, "prune", None):
        raise CTError("--dry-run requires --prune")
    db = open_history(args, ui, required=True)
    assert db is not None
    try:
        if getattr(args, "prune", None):
            cutoff = str(args.prune)
            obs, doms = db.prune(
                cutoff, dry_run=bool(getattr(args, "dry_run", False))
            )
            if getattr(args, "dry_run", False):
                ui.info(
                    f"Dry run: would prune {obs} observation(s) across "
                    f"{doms} domain(s) not seen since {cutoff}."
                )
            else:
                ui.success(
                    f"Pruned {obs} observation(s) across {doms} domain(s) "
                    f"not seen since {cutoff}."
                )
            return 0
        if not args.domains:
            overview = db.domains_overview()
            if not overview:
                ui.warn(
                    "History is empty - run a scan or watch first "
                    "(history can be disabled with --no-history)."
                )
                return 0
            ui.simple_table(
                "Tracked domains",
                ["Domain", "Names", "First seen", "Last seen"],
                [
                    [
                        row["domain"],
                        str(row["names"]),
                        format_observed(row["first_seen"]),
                        format_observed(row["last_seen"]),
                    ]
                    for row in overview
                ],
            )
            return 0

        listed = 0
        for domain in args.domains:
            rows = db.names_for(
                domain, args.limit, since=getattr(args, "since", None)
            )
            if not rows:
                ui.warn(f"No history for {domain}.")
                continue
            listed += 1
            ui.simple_table(
                f"History: {domain}",
                ["Name", "Wild", "Certs", "Seen", "First seen", "Last seen"],
                [
                    [
                        str(row["name"]),
                        "yes" if row["wildcard"] else "-",
                        str(row["cert_count"]),
                        str(row["obs_count"]),
                        format_observed(row["first_seen"]),
                        format_observed(row["last_seen"]),
                    ]
                    for row in rows
                ],
            )
        return 0 if listed else 1
    finally:
        db.close()


def cmd_export(args: argparse.Namespace, ui: "UI") -> int:
    db = open_history(args, ui, required=True)
    assert db is not None
    try:
        if args.domains:
            domains = list(args.domains)
        else:
            domains = [str(row["domain"]) for row in db.domains_overview()]
        if not domains:
            raise CTError(
                "history is empty - run a scan or watch first, or pass "
                "domains explicitly"
            )
        results: dict[str, list[NameEntry]] = {}
        for domain in domains:
            entries = db.entries_for(domain)
            if entries:
                results[domain] = entries
            else:
                ui.warn(f"No history for {domain}.")
        if not results:
            raise CTError("nothing to export from local history")
        fmt = resolve_format(args)
        export_results(results, fmt, args.output, ui)
        return 0
    finally:
        db.close()


def cmd_sources(args: argparse.Namespace, ui: "UI") -> int:
    rows: list[list[str]] = []
    for name in sorted(SOURCES):
        source = SOURCES[name]()
        note = source.description
        if name == DEFAULT_SOURCE:
            note = f"{note} (default)"
        rows.append([name, source.endpoint, note])
    ui.simple_table(
        "Available public CT sources",
        ["Source", "Endpoint", "Notes"],
        rows,
    )
    ui.note(
        "Sources are queried passively and sequentially; rate limits and "
        "terms of each service are respected."
    )
    return 0


def run(args: argparse.Namespace, ui: "UI") -> int:
    command = getattr(args, "command", None)
    if command == "scan":
        if getattr(args, "watch", False):
            return cmd_watch(args, ui)
        return cmd_scan(args, ui)
    if command == "watch":
        return cmd_watch(args, ui)
    if command == "history":
        return cmd_history(args, ui)
    if command == "export":
        return cmd_export(args, ui)
    if command == "diff":
        return cmd_diff(args, ui)
    if command == "sources":
        return cmd_sources(args, ui)
    if command == "lookup":
        return cmd_lookup(args, ui)
    if command == "expiry":
        return cmd_expiry(args, ui)
    if command == "stats":
        return cmd_stats(args, ui)
    raise CTError(f"unknown command: {command!r}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    argv_list = _normalize_argv(raw)
    ui = make_ui(
        "--no-color" in raw,
        to_stderr=stdout_export_requested(argv_list),
    )
    ui.banner(__version__)
    parser = build_parser()
    exit_code = 0
    try:
        if not raw:
            parser.error(
                "a domain or subcommand is required "
                "(try: ct_monitor.py scan example.com)"
            )
        args = parser.parse_args(argv_list)
        exit_code = run(args, ui)
    except KeyboardInterrupt:
        ui.warn("Interrupted by user.")
        exit_code = 130
    except CTError as exc:
        ui.error(str(exc))
        exit_code = 1
    finally:
        ui.footer()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
