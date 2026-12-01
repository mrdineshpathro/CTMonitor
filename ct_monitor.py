#!/usr/bin/env python3
"""ct_monitor.py - Passive Certificate Transparency (CT) monitor.

Discovers certificate names associated with a domain using the public
crt.sh JSON API. This tool performs NO DNS brute forcing, port scanning,
web crawling, or any other active scan -- it only queries public
Certificate Transparency records.

Note: CT results are public certificate records and may not include
every subdomain.

Standard library only -- no third-party packages are required.

License: MIT (see LICENSE in the repository)
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CRT_SH_ENDPOINT = "https://crt.sh/"
USER_AGENT = (
    f"ct-monitor/{__version__} "
    "(passive Certificate Transparency lookup; "
    "+https://github.com/mrdineshpathro)"
)
DEFAULT_TIMEOUT = 30.0
DEFAULT_RETRIES = 3
DEFAULT_INTERVAL = 300
MIN_INTERVAL = 60  # seconds -- be polite to the public crt.sh service
QUERY_PAUSE_SECONDS = 1.0  # pause between the two crt.sh query patterns
RETRYABLE_HTTP_CODES = {408, 425, 429, 500, 502, 503, 504}
OUTPUT_FORMATS = ("txt", "json", "csv")

LINKS: tuple[str, ...] = (
    "GitHub: https://github.com/mrdineshpathro",
    "Instagram: https://www.instagram.com/mr_dineshpatro",
    "Buy me a coffee: https://buymeacoffee.com/mrdineshpathro",
)

DISCLAIMER = (
    "Note: CT results are public certificate records and may not "
    "include every subdomain."
)

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$"
)


class CTError(Exception):
    """Fatal problem while fetching or interpreting CT data."""


# ---------------------------------------------------------------------------
# Terminal styling
# ---------------------------------------------------------------------------


def supports_color(stream: object = sys.stdout) -> bool:
    """Return True when it is safe to emit ANSI color codes."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "") == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except OSError:
        return False


class Style:
    """Tiny helper that either wraps text in ANSI codes or passes it through."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    # -- one-line message helpers ------------------------------------------

    def info(self, message: str) -> None:
        print(f"{self.cyan('[*]')} {message}")

    def ok(self, message: str) -> None:
        print(f"{self.green('[+]')} {message}")

    def warn(self, message: str) -> None:
        print(f"{self.yellow('[!]')} {message}")

    def err(self, message: str) -> None:
        print(f"{self.red('[-]')} {message}", file=sys.stderr)

    def note(self, message: str) -> None:
        print(self.dim(message))


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------


def print_banner(style: Style) -> None:
    """Print the startup banner, social links, and the CT disclaimer."""
    rule = "=" * 60
    print(style.cyan(rule))
    print(style.bold("  C T   M O N I T O R"))
    print(style.dim(f"  Passive Certificate Transparency Monitor v{__version__}"))
    print(style.cyan(rule))
    # Links are printed exactly as specified, with no ANSI codes, so they
    # copy-paste cleanly from any terminal.
    for link in LINKS:
        print(link)
    print(style.dim(DISCLAIMER))
    print()


# ---------------------------------------------------------------------------
# Domain handling
# ---------------------------------------------------------------------------


def normalize_domain(raw: str) -> str | None:
    """Clean up user input and return a normalized domain, or None if invalid.

    Accepts plain domains (example.com), wildcard prefixes (*.example.com),
    trailing dots, and full URLs (https://www.example.com/path).
    """
    value = raw.strip()
    if not value:
        return None

    # Allow a pasted URL: extract just the hostname.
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

    # Convert internationalized domain names to punycode (IDNA).
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except (UnicodeError, LookupError):
            return None

    if not DOMAIN_RE.match(value):
        return None
    return value


def domain_arg(raw: str) -> str:
    """argparse type callback for the DOMAIN positional argument."""
    domain = normalize_domain(raw)
    if domain is None:
        raise argparse.ArgumentTypeError(
            f"invalid domain: {raw!r} (expected something like example.com)"
        )
    return domain


# ---------------------------------------------------------------------------
# Certificate name parsing / matching
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertName:
    """A single normalized certificate name.

    display: normalized name with any wildcard prefix preserved
             (e.g. "*.example.com")
    base:    display with the wildcard prefix stripped, used for matching
             (e.g. "example.com")
    wildcard: True when the original SAN entry was a wildcard name
    """

    display: str
    base: str
    wildcard: bool


def normalize_name(raw: str) -> tuple[str, str, bool] | None:
    """Normalize one raw SAN entry.

    Returns (display, base, wildcard) or None when the entry is unusable.
    """
    name = raw.strip().lower()
    if not name:
        return None
    # Certificate names never contain internal whitespace; drop it defensively.
    name = re.sub(r"\s+", "", name)
    # Quoted entries occasionally show up in wild exports.
    name = name.strip('"').strip("'")
    # Fully-qualified names may carry a trailing dot.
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
        return None  # malformed / partially wildcarded label
    if " " in name or "/" in name:
        return None

    return name, name, wildcard  # display == base once prefix stripped below


def split_name_values(raw: str) -> list[str]:
    """Split a name_value blob into individual entries (newline-separated)."""
    return [piece for piece in re.split(r"[\r\n]+", raw) if piece.strip()]


def matches_domain(base: str, domain: str) -> bool:
    """True only for the requested domain and its genuine subdomains.

    Matches example.com and app.example.com, but never notexample.com
    or example.com.evil.net.
    """
    if base == domain:
        return True
    return base.endswith("." + domain)


def extract_names(records: Iterable[dict], domain: str) -> dict[str, CertName]:
    """Extract, normalize, filter, and deduplicate names from crt.sh rows."""
    found: dict[str, CertName] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        raw_blobs: list[str] = []
        for key in ("name_value", "common_name"):
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                raw_blobs.append(value)
        for blob in raw_blobs:
            for piece in split_name_values(blob):
                parsed = normalize_name(piece)
                if parsed is None:
                    continue
                raw_name, base, wildcard = parsed
                if not matches_domain(base, domain):
                    continue  # not the domain and not a genuine subdomain
                display = ("*." if wildcard else "") + base
                cert_name = CertName(
                    display=display, base=base, wildcard=wildcard
                )
                found.setdefault(display, cert_name)
    return found


def sorted_names(names: Iterable[CertName], domain: str) -> list[CertName]:
    """Bare domain first, then wildcard variant, then alphabetical."""
    return sorted(
        names,
        key=lambda n: (n.base != domain, n.wildcard, n.display),
    )


# ---------------------------------------------------------------------------
# HTTP layer (stdlib urllib) with timeout, retry, and backoff
# ---------------------------------------------------------------------------


def build_queries(domain: str) -> list[str]:
    """crt.sh patterns covering the bare domain and all subdomains."""
    return [f"%.{domain}", domain]


def build_url(query: str) -> str:
    params = urllib.parse.urlencode({"q": query, "output": "json"})
    return f"{CRT_SH_ENDPOINT}?{params}"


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


def fetch_json(url: str, timeout: float, retries: int, style: Style) -> list[dict]:
    """GET a JSON array from crt.sh with retries and clear error messages."""
    attempt = 0
    while True:
        if attempt:
            delay = _backoff_delay(attempt - 1)
            style.warn(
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
                    style.warn(
                        f"Rate-limited / overloaded by crt.sh "
                        f"(HTTP {exc.code}). Backing off ..."
                    )
                attempt += 1
                continue
            if exc.code == 429:
                raise CTError(
                    "Rate-limited by crt.sh (HTTP 429). The public CT log "
                    "is throttling requests -- wait a few minutes and retry, "
                    "or use a longer --interval in watch mode."
                ) from exc
            if exc.code in (500, 502, 503, 504):
                raise CTError(
                    f"crt.sh is temporarily unavailable (HTTP {exc.code}). "
                    f"Response: {detail}"
                ) from exc
            raise CTError(
                f"crt.sh rejected the request (HTTP {exc.code}). "
                f"Response: {detail}"
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if attempt < retries:
                attempt += 1
                continue
            raise CTError(
                f"Network error while contacting crt.sh: {reason}. "
                "Check your internet connection, proxy/VPN settings, or "
                "firewall, then try again."
            ) from exc

        # Parse the body.
        try:
            data = json.loads(raw.decode("utf-8", errors="strict"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            if attempt < retries:
                attempt += 1
                continue
            raise CTError(
                "Malformed response from crt.sh (invalid JSON). The "
                "service may be rate-limiting or returning an HTML error "
                f"page. First bytes: {_snippet(raw)!r}"
            ) from exc

        if not isinstance(data, list):
            if attempt < retries:
                attempt += 1
                continue
            raise CTError(
                "Unexpected response from crt.sh: expected a JSON array "
                f"but got {type(data).__name__}. First bytes: "
                f"{_snippet(raw)!r}"
            )
        return data


# ---------------------------------------------------------------------------
# High-level collection
# ---------------------------------------------------------------------------


def collect_names(
    domain: str, timeout: float, retries: int, style: Style
) -> dict[str, CertName]:
    """Run the crt.sh queries and return normalized names for *domain*."""
    style.info(f"Querying public CT logs at crt.sh for: {domain}")
    style.note("Passive lookup only -- no DNS brute force, scanning, or crawling.")

    results: dict[str, CertName] = {}
    failures: list[str] = []
    succeeded = 0

    for index, query in enumerate(build_queries(domain)):
        if index:
            time.sleep(QUERY_PAUSE_SECONDS)
        print(style.dim(f"  pattern: {query}"))
        url = build_url(query)
        try:
            records = fetch_json(url, timeout, retries, style)
        except CTError as exc:
            failures.append(str(exc))
            style.warn(str(exc))
            continue
        succeeded += 1
        for key, value in extract_names(records, domain).items():
            results.setdefault(key, value)

    if succeeded == 0:
        raise CTError(
            "All crt.sh queries failed: " + " | ".join(failures)
        )
    if failures:
        style.warn("Some queries failed; results may be incomplete.")
    return results


# ---------------------------------------------------------------------------
# Output rendering / saving
# ---------------------------------------------------------------------------


def resolve_format(args: argparse.Namespace) -> str:
    """Pick the output format: explicit --format, else extension, else txt."""
    if getattr(args, "format", None):
        return args.format
    if getattr(args, "output", None):
        ext = Path(args.output).suffix.lower().lstrip(".")
        if ext in OUTPUT_FORMATS:
            return ext
    return "txt"


def render_output(fmt: str, domain: str, names: Sequence[CertName]) -> str:
    if fmt == "json":
        payload = {
            "domain": domain,
            "generated_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "source": "crt.sh (public Certificate Transparency records)",
            "count": len(names),
            "names": [
                {"name": n.display, "wildcard": n.wildcard} for n in names
            ],
            "note": DISCLAIMER,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["name", "wildcard"])
        for n in names:
            writer.writerow([n.display, "true" if n.wildcard else "false"])
        return buffer.getvalue()
    # txt
    lines = [
        f"{n.display} [wildcard]" if n.wildcard else n.display
        for n in names
    ]
    return "".join(line + "\n" for line in lines)


def save_results(
    path_str: str,
    fmt: str,
    domain: str,
    names: Sequence[CertName],
    style: Style,
) -> None:
    path = Path(path_str)
    try:
        if path.parent != Path(""):
            path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            render_output(fmt, domain, names), encoding="utf-8"
        )
    except OSError as exc:
        raise CTError(f"Could not write output file {path}: {exc}") from exc
    style.ok(f"Saved {len(names)} name(s) to {path} (format: {fmt})")


def print_name_list(names: Sequence[CertName], style: Style) -> None:
    for n in names:
        marker = style.yellow("  [wildcard]") if n.wildcard else ""
        print(f"    {style.cyan(n.display)}{marker}")


# ---------------------------------------------------------------------------
# Run modes
# ---------------------------------------------------------------------------


def run_once(args: argparse.Namespace, style: Style) -> int:
    try:
        names = collect_names(args.domain, args.timeout, args.retries, style)
    except CTError as exc:
        style.err(str(exc))
        return 1

    ordered = sorted_names(names.values(), args.domain)
    print()
    if not ordered:
        style.warn(
            f"No certificate names found for {args.domain} in public CT logs."
        )
    else:
        style.ok(
            f"Found {len(ordered)} unique certificate name(s) "
            f"for {args.domain}:"
        )
        print()
        print_name_list(ordered, style)
        print()

    style.note(DISCLAIMER)

    fmt = resolve_format(args)
    if args.output:
        try:
            save_results(args.output, fmt, args.domain, ordered, style)
        except CTError as exc:
            style.err(str(exc))
            return 1
    return 0


def run_watch(args: argparse.Namespace, style: Style) -> int:
    fmt = resolve_format(args)
    seen: dict[str, CertName] = {}
    first = True

    style.info(
        f"Watch mode: checking every {args.interval}s for newly listed "
        "names. Press Ctrl+C to stop."
    )
    style.note(DISCLAIMER)

    while True:
        started = time.monotonic()
        try:
            try:
                current = collect_names(
                    args.domain, args.timeout, args.retries, style
                )
            except CTError as exc:
                style.err(str(exc))
                style.info(f"Will try again in {args.interval}s ...")
                time.sleep(args.interval)
                continue

            print()
            if first:
                ordered = sorted_names(current.values(), args.domain)
                style.ok(
                    f"Initial baseline: {len(ordered)} name(s) known for "
                    f"{args.domain}. Watching for new listings ..."
                )
                style.note(
                    "(Run without --watch to print the full list.)"
                )
                seen = dict(current)
                first = False
                if args.output and ordered:
                    try:
                        save_results(args.output, fmt, args.domain, ordered, style)
                    except CTError as exc:
                        style.err(str(exc))
            else:
                fresh_keys = [k for k in current if k not in seen]
                if fresh_keys:
                    fresh = sorted_names(
                        (current[k] for k in fresh_keys), args.domain
                    )
                    style.ok(f"{len(fresh)} newly discovered name(s):")
                    print()
                    print_name_list(fresh, style)
                    print()
                    style.note(DISCLAIMER)
                    seen.update({k: current[k] for k in fresh_keys})
                    if args.output:
                        all_ordered = sorted_names(seen.values(), args.domain)
                        try:
                            save_results(
                                args.output, fmt, args.domain, all_ordered, style
                            )
                        except CTError as exc:
                            style.err(str(exc))
                else:
                    style.info(
                        "No new names since the last check "
                        f"({len(seen)} total tracked)."
                    )

            elapsed = time.monotonic() - started
            sleep_for = max(5.0, args.interval - elapsed)
            style.info(f"Next check in {int(sleep_for)}s ...")
            time.sleep(sleep_for)
        except KeyboardInterrupt:
            print()
            style.ok(
                f"Stopped by user. {len(seen)} unique name(s) tracked "
                f"for {args.domain}."
            )
            style.note(DISCLAIMER)
            return 0


# ---------------------------------------------------------------------------
# CLI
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
            f"hammering the public crt.sh service (got {value})"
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ct_monitor.py",
        description=(
            "Passive Certificate Transparency (CT) monitor.\n"
            "Discovers certificate names associated with a domain using the\n"
            "public crt.sh JSON endpoint. Performs no DNS brute forcing, port\n"
            "scanning, crawling, or other active scans."
        ),
        epilog=(
            "examples:\n"
            "  python3 ct_monitor.py example.com\n"
            "  python3 ct_monitor.py example.com --watch --interval 300\n"
            "  python3 ct_monitor.py example.com -o names.json --format json\n"
            "  python3 ct_monitor.py example.com -o names.csv\n"
            "\n"
            "output formats: txt (default), json, csv\n"
            "\n"
            f"{DISCLAIMER}\n"
            "\n"
            "links:\n"
            + "\n".join(f"  {link}" for link in LINKS)
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "domain",
        type=domain_arg,
        metavar="DOMAIN",
        help="target domain, e.g. example.com",
    )
    parser.add_argument(
        "-w",
        "--watch",
        action="store_true",
        help="keep polling and report only newly discovered names",
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=interval_arg,
        default=DEFAULT_INTERVAL,
        metavar="SECONDS",
        help=(
            f"polling interval for --watch mode in seconds "
            f"(default: {DEFAULT_INTERVAL}, minimum: {MIN_INTERVAL})"
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help=(
            "save results to FILE; format is inferred from the file "
            "extension unless --format is given"
        ),
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=OUTPUT_FORMATS,
        default=None,
        help="output format: txt, json, or csv (default: txt)",
    )
    parser.add_argument(
        "--timeout",
        type=timeout_arg,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"per-request timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--retries",
        type=retries_arg,
        default=DEFAULT_RETRIES,
        metavar="N",
        help=(
            f"retries for transient network/rate-limit errors "
            f"(default: {DEFAULT_RETRIES})"
        ),
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help=(
            "disable ANSI colors (also auto-disabled when stdout is not a "
            "terminal or when NO_COLOR is set)"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)

    # Decide color support before parsing so the banner (and --help) always
    # show the links, even when argparse exits early.
    no_color = "--no-color" in argv_list
    style = Style(supports_color(sys.stdout) and not no_color)
    print_banner(style)

    parser = build_parser()
    args = parser.parse_args(argv_list)

    try:
        if args.watch:
            return run_watch(args, style)
        return run_once(args, style)
    except KeyboardInterrupt:
        print()
        style.warn("Interrupted by user.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
