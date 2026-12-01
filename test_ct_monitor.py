#!/usr/bin/env python3
"""Tests for ct_monitor.py.

All HTTP is mocked - these tests never contact real services.

Run:  python3 -m unittest test_ct_monitor -v
"""

from __future__ import annotations

import argparse
import io
import json
import tempfile
import unittest
import urllib.error
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import ct_monitor as m

# ---------------------------------------------------------------------------
# Fixtures: canned crt.sh-style rows
# ---------------------------------------------------------------------------

SUBS_ROWS = [
    {
        "id": 101,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "*.example.com\napp.example.com",
        "common_name": "example.com",
        "not_before": "2025-01-01T00:00:00",
        "not_after": "2025-04-01T00:00:00",
        "sha256": "aa" * 32,
    },
    {
        "id": 102,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "api.example.com",
        "common_name": "api.example.com",
        "not_before": "2025-02-01T00:00:00",
        "not_after": "2025-05-01T00:00:00",
        "sha256": "bb" * 32,
    },
    {  # lookalike - must be filtered out
        "id": 103,
        "issuer_name": "C=XX, O=Bad Actor, CN=notexample.com",
        "name_value": "notexample.com\n*.notexample.com",
        "common_name": "notexample.com",
        "not_before": "2025-01-01T00:00:00",
        "not_after": "2025-04-01T00:00:00",
        "sha256": "dd" * 32,
    },
    {  # case variation of the bare domain
        "id": 104,
        "issuer_name": "C=US, O=Google Trust Services, CN=WE2",
        "name_value": "EXAMPLE.COM",
        "common_name": "",
        "not_before": "2024-01-01T00:00:00",
        "not_after": "2024-03-31T00:00:00",
        "sha256": "ee" * 32,
    },
    {  # same cert as the bare-domain pattern returns (dedupe check)
        "id": 105,
        "issuer_name": None,
        "name_value": "example.com",
        "common_name": "example.com",
        "not_before": "2024-06-01T00:00:00",
        "not_after": "2024-08-30T00:00:00",
        "sha256": "ff" * 32,
    },
]

BARE_ROWS = [
    SUBS_ROWS[4],  # id 105 returned by both patterns on purpose
    {
        "id": 106,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "www.example.com\nmail.example.com.",
        "common_name": "www.example.com",
        "not_before": "2025-03-01T00:00:00",
        "not_after": "2025-06-01T00:00:00",
        "sha256": "11" * 32,
    },
]

NEW_ROW = {
    "id": 999,
    "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
    "name_value": "cdn.example.com",
    "common_name": "cdn.example.com",
    "not_before": "2025-07-01T00:00:00",
    "not_after": "2025-10-01T00:00:00",
    "sha256": "22" * 32,
}


def rows_for_query(query: str) -> list[dict]:
    if query.startswith("%"):
        return SUBS_ROWS
    return BARE_ROWS


def fake_http_static(url: str, timeout: float) -> bytes:
    query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["q"][0]
    return json.dumps(rows_for_query(query)).encode()


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://crt.sh/?q=test", code, "error", None, io.BytesIO(body)
    )


def plain_ui() -> tuple[m.PlainUI, io.StringIO, io.StringIO]:
    out, err = io.StringIO(), io.StringIO()
    return m.PlainUI(enabled=False, out=out, err=err), out, err


def parse(argv: list[str]):
    return m.build_parser().parse_args(argv)


# ---------------------------------------------------------------------------
# Domain validation
# ---------------------------------------------------------------------------


class DomainTests(unittest.TestCase):
    def test_normalize_valid(self) -> None:
        self.assertEqual(m.normalize_domain("Example.COM"), "example.com")
        self.assertEqual(
            m.normalize_domain("https://www.Example.com/path"), "www.example.com"
        )
        self.assertEqual(m.normalize_domain("*.example.com."), "example.com")
        self.assertEqual(m.normalize_domain(" example.com "), "example.com")

    def test_normalize_invalid(self) -> None:
        for bad in ("", "not_a_domain", "single", "a b.com", "-x.com"):
            with self.subTest(bad=bad):
                self.assertIsNone(m.normalize_domain(bad))

    def test_domain_arg_raises(self) -> None:
        with self.assertRaises(Exception):
            m.domain_arg("not_a_domain")

    def test_domains_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "domains.txt"
            path.write_text(
                "# comment line\n"
                "example.com\n"
                "\n"
                "other.org  # trailing comment\n"
                "EXAMPLE.com\n",  # duplicate after normalization
                encoding="utf-8",
            )
            domains = m.load_domains_file(str(path))
            self.assertEqual(domains, ["example.com", "other.org"])

    def test_domains_file_invalid_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "domains.txt"
            path.write_text("example.com\nnot_a_domain\n", encoding="utf-8")
            with self.assertRaises(m.CTError) as ctx:
                m.load_domains_file(str(path))
            self.assertIn("line 2", str(ctx.exception))

    def test_domains_file_missing(self) -> None:
        with self.assertRaises(m.CTError):
            m.load_domains_file("/nonexistent/domains.txt")

    def test_collect_domains_dedupes(self) -> None:
        args = parse(["scan", "example.com", "EXAMPLE.com", "other.org"])
        self.assertEqual(
            m.collect_domains(args), ["example.com", "other.org"]
        )


# ---------------------------------------------------------------------------
# Name normalization / matching / aggregation
# ---------------------------------------------------------------------------


class NameTests(unittest.TestCase):
    def test_normalize_case_and_whitespace(self) -> None:
        self.assertEqual(
            m.normalize_name("  APP.Example.COM \n"), ("app.example.com", False)
        )

    def test_normalize_wildcards(self) -> None:
        self.assertEqual(m.normalize_name("*.example.com"),
                         ("example.com", True))
        self.assertEqual(m.normalize_name("%.example.com"),
                         ("example.com", True))

    def test_normalize_rejects_junk(self) -> None:
        self.assertIsNone(m.normalize_name(""))
        self.assertIsNone(m.normalize_name("*"))
        self.assertIsNone(m.normalize_name("foo*bar.example.com"))
        self.assertIsNone(m.normalize_name("mail.example.com."[:-1] + "*"))

    def test_trailing_dot_and_quotes(self) -> None:
        self.assertEqual(m.normalize_name("mail.example.com."),
                         ("mail.example.com", False))
        self.assertEqual(m.normalize_name('"quoted.example.com"'),
                         ("quoted.example.com", False))

    def test_split_newline_sans(self) -> None:
        parts = m.split_name_values("a.example.com\nb.example.com\r\nc.example.com")
        self.assertEqual(len(parts), 3)

    def test_matches_domain_genuine_subdomains_only(self) -> None:
        self.assertTrue(m.matches_domain("example.com", "example.com"))
        self.assertTrue(m.matches_domain("app.example.com", "example.com"))
        self.assertTrue(m.matches_domain("deep.sub.example.com", "example.com"))
        self.assertFalse(m.matches_domain("notexample.com", "example.com"))
        self.assertFalse(m.matches_domain("evilexample.com", "example.com"))
        self.assertFalse(m.matches_domain("example.com.evil.net", "example.com"))

    def test_aggregate_dedupe_merge_and_sort(self) -> None:
        source = m.CrtShSource()
        ui, _, _ = plain_ui()
        with mock.patch.object(m, "http_get", fake_http_static):
            records = source.fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        entries = m.aggregate_names(records, "example.com")
        names = [e.name for e in entries]
        self.assertEqual(
            names,
            [
                "example.com",
                "*.example.com",
                "api.example.com",
                "app.example.com",
                "mail.example.com",
                "www.example.com",
            ],
        )
        self.assertNotIn("notexample.com", names)

        bare = entries[0]
        # example.com appears via row 101 (common_name), row 104, row 105;
        # row 105 is returned by both patterns but deduplicated.
        self.assertEqual(bare.certs, 3)
        self.assertEqual(bare.not_before, "2024-01-01T00:00:00")  # earliest
        self.assertEqual(bare.not_after, "2025-04-01T00:00:00")   # latest
        self.assertIn("Let's Encrypt", bare.issuer or "")
        self.assertEqual(bare.source, "crt.sh")
        self.assertTrue(bare.observed_at)

        wildcard = entries[1]
        self.assertTrue(wildcard.wildcard)
        self.assertEqual(wildcard.name, "*.example.com")


# ---------------------------------------------------------------------------
# CrtShSource with mocked HTTP
# ---------------------------------------------------------------------------


class SourceTests(unittest.TestCase):
    def test_registry_and_modularity(self) -> None:
        self.assertEqual(m.get_source("crt.sh").name, "crt.sh")
        with self.assertRaises(m.CTError):
            m.get_source("nope")

        class FakeSource(m.CTSource):
            name = "fake"
            endpoint = "https://example.invalid/"
            description = "test source"

            def fetch(self, domain, *, timeout, retries, ui):
                return []

        m.SOURCES["fake"] = FakeSource
        try:
            self.assertIsInstance(m.get_source("fake"), FakeSource)
        finally:
            del m.SOURCES["fake"]

    def test_build_url(self) -> None:
        url = m.CrtShSource().build_url("%.example.com")
        self.assertIn("output=json", url)
        self.assertIn("q=%25.example.com", url)

    def test_fetch_parses_details_and_filters(self) -> None:
        ui, _, _ = plain_ui()
        with mock.patch.object(m, "http_get", fake_http_static):
            records = m.CrtShSource().fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        self.assertTrue(records)
        for record in records:
            self.assertEqual(record.source, "crt.sh")
            self.assertTrue(record.observed_at)
            self.assertTrue(
                record.base == "example.com"
                or record.base.endswith(".example.com")
            )
        wildcard = [r for r in records if r.wildcard]
        self.assertTrue(wildcard)
        self.assertEqual(wildcard[0].name, "*.example.com")
        self.assertTrue(any(r.issuer for r in records))
        self.assertTrue(any(r.not_before for r in records))
        self.assertTrue(any(r.cert_id for r in records))

        # same cert (id 105) returned by both patterns is deduplicated
        id105 = [r for r in records if r.cert_id == "105"]
        self.assertEqual(len(id105), 1)


# ---------------------------------------------------------------------------
# HTTP error handling (all mocked)
# ---------------------------------------------------------------------------


class FetchErrorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ui, self.out, self.err = plain_ui()

    def test_rate_limit_then_success(self) -> None:
        payload = json.dumps(BARE_ROWS).encode()
        with mock.patch.object(
            m, "http_get", side_effect=[http_error(429, b"slow down"), payload]
        ), mock.patch.object(m.time, "sleep") as sleep:
            data = m.fetch_json("https://crt.sh/?q=x", 5.0, 1, self.ui)
        self.assertEqual(len(data), len(BARE_ROWS))
        sleep.assert_called_once()
        self.assertIn("Rate-limited", self.out.getvalue())

    def test_rate_limit_exhausted(self) -> None:
        with mock.patch.object(
            m, "http_get", side_effect=http_error(429, b"slow")
        ):
            with self.assertRaises(m.CTError) as ctx:
                m.fetch_json("https://crt.sh/?q=x", 5.0, 0, self.ui)
        self.assertIn("Rate-limited", str(ctx.exception))

    def test_malformed_response(self) -> None:
        with mock.patch.object(
            m, "http_get", return_value=b"<html>gateway error</html>"
        ):
            with self.assertRaises(m.CTError) as ctx:
                m.fetch_json("https://crt.sh/?q=x", 5.0, 0, self.ui)
        self.assertIn("Malformed response", str(ctx.exception))

    def test_non_list_response(self) -> None:
        with mock.patch.object(
            m, "http_get", return_value=b'{"error": "nope"}'
        ):
            with self.assertRaises(m.CTError) as ctx:
                m.fetch_json("https://crt.sh/?q=x", 5.0, 0, self.ui)
        self.assertIn("Unexpected response", str(ctx.exception))

    def test_network_error(self) -> None:
        with mock.patch.object(
            m, "http_get",
            side_effect=urllib.error.URLError("name or service not known"),
        ):
            with self.assertRaises(m.CTError) as ctx:
                m.fetch_json("https://crt.sh/?q=x", 5.0, 0, self.ui)
        self.assertIn("Network error", str(ctx.exception))

    def test_backoff_is_capped_and_jittered(self) -> None:
        for attempt in range(0, 12):
            delay = m._backoff_delay(attempt)
            self.assertLessEqual(delay, 61.0)
            self.assertGreaterEqual(delay, 0.0)


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


class ExportTests(unittest.TestCase):
    def _results(self) -> dict[str, list[m.NameEntry]]:
        return {
            "example.com": [
                m.NameEntry(
                    name="example.com",
                    base="example.com",
                    wildcard=False,
                    certs=2,
                    source="crt.sh",
                    observed_at="2026-12-01T10:00:00+00:00",
                    issuer="C=US, O=Google Trust Services, CN=WE2",
                    not_before="2024-01-01T00:00:00",
                    not_after="2024-08-30T00:00:00",
                    cert_id="104",
                    sha256="ee" * 32,
                ),
                m.NameEntry(
                    name="*.example.com",
                    base="example.com",
                    wildcard=True,
                    certs=1,
                    source="crt.sh",
                    observed_at="2026-12-01T10:00:00+00:00",
                ),
            ]
        }

    def test_txt_json_csv_have_no_ansi_and_correct_content(self) -> None:
        results = self._results()
        for fmt in ("txt", "json", "csv"):
            with self.subTest(fmt=fmt):
                text = m.render_export(fmt, results)
                self.assertNotIn("\x1b", text)

        txt = m.render_export("txt", results)
        self.assertIn("*.example.com [wildcard]", txt)
        self.assertIn(m.DISCLAIMER, txt)

        data = json.loads(m.render_export("json", results))
        names = data["results"]["example.com"]["names"]
        self.assertEqual(data["results"]["example.com"]["count"], 2)
        self.assertEqual(names[0]["source"], "crt.sh")
        self.assertTrue(names[1]["wildcard"])
        self.assertIn("incomplete", data["disclaimer"])

        csv_lines = m.render_export("csv", results).splitlines()
        self.assertTrue(csv_lines[0].startswith("domain,name,wildcard"))
        self.assertEqual(len(csv_lines), 3)

    def test_resolve_format_inference(self) -> None:
        args = parse(["scan", "example.com", "-o", "x.json"])
        self.assertEqual(m.resolve_format(args), "json")
        args = parse(["scan", "example.com", "-o", "x.csv", "-f", "txt"])
        self.assertEqual(m.resolve_format(args), "txt")
        args = parse(["scan", "example.com"])
        self.assertEqual(m.resolve_format(args), "txt")

    def test_output_path_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(m.CTError):
                m.validate_output_path(tmp)  # a directory
            nested = Path(tmp) / "a" / "b" / "out.json"
            self.assertEqual(m.validate_output_path(str(nested)), nested)
            with self.assertRaises(m.CTError):
                m.validate_output_path("   ")

    def test_export_results_writes_file(self) -> None:
        ui, out, _ = plain_ui()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            m.export_results(self._results(), "json", str(path), ui)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["results"]["example.com"]["count"], 2)
        self.assertIn("Exported 2 name(s)", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())


# ---------------------------------------------------------------------------
# SQLite history
# ---------------------------------------------------------------------------


class HistoryTests(unittest.TestCase):
    def _entry(self, **overrides: object) -> m.NameEntry:
        base: dict = dict(
            name="app.example.com",
            base="example.com",
            wildcard=False,
            certs=1,
            source="crt.sh",
            observed_at="2026-12-01T10:00:00+00:00",
            issuer="C=US, O=Test, CN=Test",
            not_before="2025-01-01T00:00:00",
            not_after="2025-04-01T00:00:00",
            cert_id="1",
        )
        base.update(overrides)
        return m.NameEntry(**base)  # type: ignore[arg-type]

    def test_record_and_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries("example.com", [self._entry()])
                self.assertEqual(
                    db.known_names("example.com"), {"app.example.com"}
                )
                overview = db.domains_overview()
                self.assertEqual(overview[0]["domain"], "example.com")
                self.assertEqual(overview[0]["names"], 1)

    def test_merge_across_observations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries("example.com", [self._entry()])
                db.record_entries(
                    "example.com",
                    [
                        self._entry(
                            observed_at="2026-12-02T10:00:00+00:00",
                            issuer=None,
                            not_before="2024-12-01T00:00:00",
                            not_after="2025-06-01T00:00:00",
                        )
                    ],
                )
                rows = db.names_for("example.com", 10)
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual(row["obs_count"], 2)
                self.assertEqual(row["first_seen"], "2026-12-01T10:00:00+00:00")
                self.assertEqual(row["last_seen"], "2026-12-02T10:00:00+00:00")
                self.assertEqual(row["not_before"], "2024-12-01T00:00:00")
                self.assertEqual(row["not_after"], "2025-06-01T00:00:00")
                self.assertEqual(row["issuer"], "C=US, O=Test, CN=Test")

    def test_entries_for_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com",
                    [self._entry(), self._entry(name="*.example.com",
                                                wildcard=True)],
                )
                entries = db.entries_for("example.com")
                self.assertEqual(len(entries), 2)
                self.assertTrue(any(e.wildcard for e in entries))

    def test_history_command_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries("example.com", [self._entry()])
            ui, out, _ = plain_ui()
            args = parse(
                ["history", "example.com", "--db", str(db_path), "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("example.com", text)
            self.assertIn("app.example.com", text)
            self.assertNotIn("\x1b", text)

    def test_export_command_from_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries("example.com", [self._entry()])
            out_file = Path(tmp) / "from_history.json"
            ui, out, _ = plain_ui()
            args = parse(
                ["export", "--db", str(db_path), "-o", str(out_file)]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            data = json.loads(out_file.read_text(encoding="utf-8"))
            names = data["results"]["example.com"]["names"]
            self.assertEqual(names[0]["name"], "app.example.com")
            self.assertNotIn("\x1b", out_file.read_text(encoding="utf-8"))

    def test_history_disabled_is_an_error_for_history_cmd(self) -> None:
        ui, _, err = plain_ui()
        args = parse(["history", "--no-history"])
        with self.assertRaises(m.CTError):
            m.run(args, ui)


# ---------------------------------------------------------------------------
# CLI behavior
# ---------------------------------------------------------------------------


class CliTests(unittest.TestCase):
    def test_normalize_argv_implicit_scan(self) -> None:
        self.assertEqual(
            m._normalize_argv(["example.com"]), ["scan", "example.com"]
        )
        self.assertEqual(
            m._normalize_argv(["--no-color", "example.com"]),
            ["scan", "--no-color", "example.com"],
        )
        self.assertEqual(m._normalize_argv(["watch", "x.com"]),
                         ["watch", "x.com"])
        self.assertEqual(m._normalize_argv(["-h"]), ["-h"])
        self.assertEqual(m._normalize_argv([]), [])

    def test_argparse_validation(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["scan", "not_a_domain"])
        with self.assertRaises(SystemExit):
            parse(["watch", "example.com", "--interval", "5"])
        with self.assertRaises(SystemExit):
            parse(["scan", "example.com", "--timeout", "-1"])

    def test_no_args_errors(self) -> None:
        ui, _, _ = plain_ui()
        stderr = io.StringIO()
        with mock.patch.object(m, "make_ui", return_value=ui):
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as ctx:
                    m.main([])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("domain or subcommand", stderr.getvalue())

    def test_sources_command(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(["sources", "--no-color"])
        rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("crt.sh", out.getvalue())
        self.assertIn("https://crt.sh/", out.getvalue())

    def test_footer_links_are_exact(self) -> None:
        ui, out, _ = plain_ui()
        ui.footer()
        lines = out.getvalue().splitlines()
        for link in m.LINKS:
            self.assertIn(link, lines)

    def test_watch_flag_routes_to_watch(self) -> None:
        ui, _, _ = plain_ui()
        args = parse(["scan", "example.com", "--watch", "--interval", "60"])
        with mock.patch.object(m, "cmd_watch", return_value=42) as watch:
            rc = m.run(args, ui)
        self.assertEqual(rc, 42)
        watch.assert_called_once()

    def test_unknown_source(self) -> None:
        with self.assertRaises(m.CTError):
            m.get_source("does-not-exist")


# ---------------------------------------------------------------------------
# End-to-end: scan with mocked HTTP (no network)
# ---------------------------------------------------------------------------


class ScanEndToEndTests(unittest.TestCase):
    def test_scan_plain_output(self) -> None:
        ui, out, err = plain_ui()
        args = parse(
            ["scan", "example.com", "--no-color", "--retries", "0",
             "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0, err.getvalue())
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertIn("example.com", text)
        self.assertIn("*.example.com", text)
        self.assertIn("Let's Encrypt", text)
        self.assertIn("Source: crt.sh", text)
        self.assertIn("Scan summary", text)

    def test_scan_filters_lookalikes(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--no-color", "--retries", "0",
             "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            m.run(args, ui)
        text = out.getvalue()
        self.assertNotIn("notexample.com", text)

    def test_scan_multi_domain_with_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            file_path = Path(tmp) / "d.txt"
            file_path.write_text("other.org\n", encoding="utf-8")
            ui, out, _ = plain_ui()
            args = parse(
                ["scan", "example.com", "-F", str(file_path), "--no-color",
                 "--retries", "0", "--no-history"]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("example.com", text)
            self.assertIn("other.org", text)

    def test_scan_all_lookups_fail(self) -> None:
        ui, _, err = plain_ui()
        args = parse(
            ["scan", "example.com", "--no-color", "--retries", "0",
             "--no-history"]
        )
        with mock.patch.object(
            m, "http_get",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            with self.assertRaises(m.CTError) as ctx:
                m.run(args, ui)
        self.assertIn("all lookups failed", str(ctx.exception))

    def test_scan_writes_history_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            ui, _, _ = plain_ui()
            args = parse(
                ["scan", "example.com", "--no-color", "--retries", "0",
                 "--db", str(db_path)]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            with m.HistoryDB(db_path) as db:
                known = db.known_names("example.com")
            self.assertIn("example.com", known)
            self.assertIn("*.example.com", known)
            self.assertNotIn("notexample.com", known)


# ---------------------------------------------------------------------------
# End-to-end: watch with mocked HTTP (no network, no real sleeping)
# ---------------------------------------------------------------------------


class WatchEndToEndTests(unittest.TestCase):
    def test_watch_baseline_then_new_only(self) -> None:
        ui, out, err = plain_ui()
        args = parse(
            ["watch", "example.com", "--interval", "60", "--retries", "0",
             "--no-history", "--no-color"]
        )

        calls = {"n": 0}

        def fake_http(url: str, timeout: float) -> bytes:
            calls["n"] += 1
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(url).query
            )["q"][0]
            cycle = (calls["n"] - 1) // 2
            if query.startswith("%"):
                rows = list(SUBS_ROWS)
                if cycle >= 1:
                    rows.append(NEW_ROW)
            else:
                rows = list(BARE_ROWS)
            return json.dumps(rows).encode()

        sleeps = {"n": 0}

        def fake_sleep(seconds: float) -> None:
            sleeps["n"] += 1
            if sleeps["n"] >= 4:  # cycle1 pause+interval, cycle2 pause+interval
                raise KeyboardInterrupt

        with mock.patch.object(m, "http_get", side_effect=fake_http), \
                mock.patch.object(m.time, "sleep", side_effect=fake_sleep):
            rc = m.run(args, ui)

        self.assertEqual(rc, 0, err.getvalue())
        text = out.getvalue()
        self.assertIn("Baseline: example.com", text)
        self.assertNotIn("www.example.com", text)  # baseline lists no names
        self.assertIn("cdn.example.com", text)      # cycle-2 new name
        self.assertIn("newly discovered", text)
        self.assertIn("Stopped by user", text)
        self.assertNotIn("notexample.com", text)
        self.assertNotIn("\x1b", text)

    def test_watch_without_history_still_works(self) -> None:
        # Same flow via the legacy `scan --watch` spelling.
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--watch", "--interval", "60",
             "--retries", "0", "--no-history", "--no-color"]
        )

        def fake_http(url: str, timeout: float) -> bytes:
            return json.dumps(BARE_ROWS).encode()

        sleeps = {"n": 0}

        def fake_sleep(seconds: float) -> None:
            sleeps["n"] += 1
            if sleeps["n"] >= 4:
                raise KeyboardInterrupt

        with mock.patch.object(m, "http_get", side_effect=fake_http), \
                mock.patch.object(m.time, "sleep", side_effect=fake_sleep):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("Baseline: example.com", out.getvalue())


# ---------------------------------------------------------------------------
# main() wiring + Rich (when installed)
# ---------------------------------------------------------------------------


class MainWiringTests(unittest.TestCase):
    def test_main_scan_shows_footer_links_without_ansi(self) -> None:
        ui, out, err = plain_ui()
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "res.json"
            with mock.patch.object(m, "make_ui", return_value=ui), \
                    mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.main(
                    ["scan", "example.com", "--no-color", "--retries", "0",
                     "--no-history", "-o", str(out_file)]
                )
            self.assertEqual(rc, 0, err.getvalue())
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertIn("example.com", data["results"])
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        for link in m.LINKS:
            self.assertIn(link, text)
        self.assertIn(m.DISCLAIMER.split(";")[0], text)

    def test_main_network_failure_exit_code(self) -> None:
        ui, out, err = plain_ui()
        with mock.patch.object(m, "make_ui", return_value=ui), \
                mock.patch.object(
                    m, "http_get",
                    side_effect=urllib.error.URLError("down"),
                ), mock.patch.object(m.time, "sleep"):
            rc = m.main(
                ["scan", "example.com", "--no-color", "--retries", "0",
                 "--no-history"]
            )
        self.assertEqual(rc, 1)
        self.assertIn("Network error", err.getvalue())
        for link in m.LINKS:
            self.assertIn(link, out.getvalue())  # footer still shown

    @unittest.skipUnless(m.RICH_AVAILABLE, "Rich not installed")
    def test_rich_no_color_has_no_ansi(self) -> None:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            ui = m.RichUI(no_color=True)
            ui.banner(m.__version__)
            ui.records_table(
                "example.com",
                [
                    m.NameEntry(
                        name="example.com",
                        base="example.com",
                        wildcard=False,
                        certs=1,
                        source="crt.sh",
                        observed_at="2026-12-01T10:00:00+00:00",
                    )
                ],
            )
            ui.footer()
        text = buffer.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertIn("GitHub: https://github.com/mrdineshpathro", text)
        self.assertIn("example.com", text)

    @unittest.skipUnless(m.RICH_AVAILABLE, "Rich not installed")
    def test_rich_make_ui_respects_no_color(self) -> None:
        ui = m.make_ui(True)
        self.assertIsInstance(ui, m.RichUI)
        self.assertTrue(ui.no_color)


# ---------------------------------------------------------------------------
# v2.1: --grep filtering
# ---------------------------------------------------------------------------


class GrepTests(unittest.TestCase):
    def test_scan_grep_filters_names(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--grep", "^api", "--no-color",
             "--retries", "0", "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("api.example.com", text)
        self.assertNotIn("www.example.com", text)
        self.assertNotIn("notexample.com", text)

    def test_scan_grep_no_match_message(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--grep", "^nomatch", "--no-color",
             "--retries", "0", "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("no certificate names matched", out.getvalue())

    def test_invalid_grep_rejected_at_parse_time(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["scan", "example.com", "--grep", "["])


# ---------------------------------------------------------------------------
# v2.1: -o - clean stdout export
# ---------------------------------------------------------------------------


class StdoutExportTests(unittest.TestCase):
    def test_stdout_export_requested_detection(self) -> None:
        self.assertTrue(
            m.stdout_export_requested(["scan", "x.com", "-o", "-"])
        )
        self.assertTrue(m.stdout_export_requested(["--output=-"]))
        self.assertFalse(
            m.stdout_export_requested(["scan", "x.com", "-o", "f.json"])
        )

    def test_stdout_export_json_is_pipe_clean(self) -> None:
        ui, ui_out, ui_err = plain_ui()
        stdout = io.StringIO()
        with mock.patch.object(m, "make_ui", return_value=ui), \
                mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"), \
                redirect_stdout(stdout):
            rc = m.main(
                ["scan", "example.com", "--no-color", "--retries", "0",
                 "--no-history", "-o", "-", "--format", "json"]
            )
        self.assertEqual(rc, 0, ui_err.getvalue())
        data = json.loads(stdout.getvalue())  # stdout is pure JSON
        self.assertIn("example.com", data["results"])
        # Banner/tables went to the UI stream, not stdout.
        self.assertNotIn("C T   M O N I T O R", stdout.getvalue())
        self.assertIn("Exported", ui_out.getvalue())


# ---------------------------------------------------------------------------
# v2.1: watch --once / --fail-on-new
# ---------------------------------------------------------------------------


class WatchOnceTests(unittest.TestCase):
    def test_once_establishes_baseline_without_history(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["watch", "example.com", "--once", "--retries", "0",
             "--no-history", "--no-color"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("Baseline established: example.com", out.getvalue())

    def test_once_reports_new_and_exit_code_10(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com",
                    [m.NameEntry(
                        name="app.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-11-01T10:00:00+00:00",
                    )],
                )
            ui, out, _ = plain_ui()
            args = parse(
                ["watch", "example.com", "--once", "--fail-on-new",
                 "--retries", "0", "--db", str(db_path), "--no-color"]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, m.EXIT_NEW_NAMES)
            text = out.getvalue()
            self.assertIn("newly discovered", text)
            self.assertIn("api.example.com", text)
            self.assertNotIn("notexample.com", text)

            # Second run against the updated history: nothing new.
            ui2, out2, _ = plain_ui()
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc2 = m.run(args, ui2)
            self.assertEqual(rc2, 0)
            self.assertIn("no new names", out2.getvalue())

    def test_fail_on_new_requires_once(self) -> None:
        ui, _, _ = plain_ui()
        args = parse(
            ["watch", "example.com", "--fail-on-new", "--retries", "0",
             "--no-history", "--no-color"]
        )
        with self.assertRaises(m.CTError) as ctx:
            m.run(args, ui)
        self.assertIn("--fail-on-new requires --once", str(ctx.exception))


# ---------------------------------------------------------------------------
# v2.1: expiry / stats / history --since
# ---------------------------------------------------------------------------


class ExpiryStatsTests(unittest.TestCase):
    @staticmethod
    def _entry(name: str, not_after: str, **over: object) -> m.NameEntry:
        base: dict = dict(
            name=name,
            base=name.lstrip("*."),
            wildcard=name.startswith("*."),
            certs=1,
            source="crt.sh",
            observed_at="2026-12-01T10:00:00+00:00",
            issuer="C=US, O=Test CA, CN=Test",
            not_after=not_after,
        )
        base.update(over)
        return m.NameEntry(**base)  # type: ignore[arg-type]

    def _seed(self, db_path: Path) -> None:
        now = m.datetime.now(m.timezone.utc)
        iso = lambda days: (now + m.timedelta(days=days)).isoformat(
            timespec="seconds"
        )
        recent = (now - m.timedelta(hours=1)).isoformat(timespec="seconds")
        with m.HistoryDB(db_path) as db:
            db.record_entries("example.com", [
                self._entry("old.example.com", iso(-10),
                            observed_at=recent),
                self._entry("soon.example.com", iso(5),
                            observed_at=recent),
                self._entry("mid.example.com", iso(20),
                            observed_at=recent),
                self._entry("far.example.com", iso(400),
                            observed_at=recent),
            ])

    def test_expiry_window_and_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            ui, out, _ = plain_ui()
            args = parse(
                ["expiry", "--days", "30", "--db", str(db_path),
                 "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("Expiring certificates", text)
            self.assertIn("old.example.com", text)
            self.assertIn("soon.example.com", text)
            self.assertIn("mid.example.com", text)
            self.assertNotIn("far.example.com", text)
            # Most urgent (already expired) listed first.
            self.assertLess(
                text.index("old.example.com"), text.index("soon.example.com")
            )
            self.assertIn("Expiry summary", text)

    def test_expiry_no_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            now = m.datetime.now(m.timezone.utc)
            far = (now + m.timedelta(days=400)).isoformat(timespec="seconds")
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com", [self._entry("far.example.com", far)]
                )
            ui, out, _ = plain_ui()
            args = parse(
                ["expiry", "--days", "30", "--db", str(db_path),
                 "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            self.assertIn(
                "No certificates in history expire within 30 day(s)",
                out.getvalue(),
            )

    def test_expiry_domain_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            ui, out, _ = plain_ui()
            args = parse(
                ["expiry", "other.org", "--days", "30",
                 "--db", str(db_path), "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            self.assertIn("No certificates in history expire", out.getvalue())

    def test_stats_summary_and_recent_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            ui, out, _ = plain_ui()
            args = parse(["stats", "--db", str(db_path), "--no-color"])
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("History statistics", text)
            self.assertIn("Names tracked", text)
            self.assertIn("4 (0 wildcard)", text)
            self.assertIn("New in the last 7 days", text)
            self.assertIn("soon.example.com", text)

    def test_stats_empty_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path):
                pass
            ui, out, _ = plain_ui()
            args = parse(["stats", "--db", str(db_path), "--no-color"])
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            self.assertIn("History is empty", out.getvalue())

    def test_history_since_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            now = m.datetime.now(m.timezone.utc)
            recent_iso = (now - m.timedelta(days=1)).isoformat(
                timespec="seconds"
            )
            stale_iso = (now - m.timedelta(days=180)).isoformat(
                timespec="seconds"
            )
            with m.HistoryDB(db_path) as db:
                db.record_entries("example.com", [
                    m.NameEntry(
                        name="recent.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at=recent_iso,
                    ),
                    m.NameEntry(
                        name="stale.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at=stale_iso,
                    ),
                ])
            ui, out, _ = plain_ui()
            args = parse(
                ["history", "example.com", "--since", "7d",
                 "--db", str(db_path), "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("recent.example.com", text)
            self.assertNotIn("stale.example.com", text)

    def test_invalid_period_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["history", "--since", "xyz"])


# ---------------------------------------------------------------------------
# v2.1: lookup by SHA-256 fingerprint
# ---------------------------------------------------------------------------


LOOKUP_ROWS = [
    {
        "id": 555,
        "issuer_name": "C=US, O=Example CA, CN=Example CA",
        "name_value": "app.example.com\napi.example.net",
        "common_name": "app.example.com",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2026-04-01T00:00:00",
        "sha256": "ab" * 32,
    },
]


class LookupTests(unittest.TestCase):
    def test_lookup_shows_all_cert_names_and_details(self) -> None:
        ui, out, _ = plain_ui()
        digest = "ab" * 32
        args = parse(
            ["lookup", "--sha256", digest, "--no-color", "--retries", "0"]
        )
        with mock.patch.object(
            m, "http_get", return_value=json.dumps(LOOKUP_ROWS).encode()
        ) as http:
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        # No domain filter on a fingerprint lookup: both SANs are shown.
        text = out.getvalue()
        self.assertIn("app.example.com", text)
        self.assertIn("api.example.net", text)
        self.assertIn("Certificate details", text)
        self.assertIn("Example CA", text)
        self.assertIn("555", text)
        self.assertIn("sha256=" + digest, http.call_args[0][0])

    def test_lookup_no_match(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["lookup", "--sha256", "cd" * 32, "--no-color", "--retries", "0"]
        )
        with mock.patch.object(m, "http_get", return_value=b"[]"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("No certificate found", out.getvalue())

    def test_lookup_bad_fingerprint_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["lookup", "--sha256", "zz"])


# ---------------------------------------------------------------------------
# v2.2: lookup by crt.sh certificate id
# ---------------------------------------------------------------------------


class LookupIdTests(unittest.TestCase):
    def test_lookup_by_id_queries_id_param(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(["lookup", "--id", "555", "--no-color", "--retries", "0"])
        with mock.patch.object(
            m, "http_get", return_value=json.dumps(LOOKUP_ROWS).encode()
        ) as http:
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        url = http.call_args[0][0]
        self.assertIn("id=555", url)
        text = out.getvalue()
        self.assertIn("app.example.com", text)
        self.assertIn("api.example.net", text)
        self.assertIn("Certificate id 555", text)
        self.assertIn("555", text)

    def test_lookup_id_and_sha256_mutually_exclusive(self) -> None:
        digest = "ab" * 32
        with self.assertRaises(SystemExit):
            parse(["lookup", "--sha256", digest, "--id", "5"])
        with self.assertRaises(SystemExit):
            parse(["lookup"])  # one target is required

    def test_cert_id_arg_validation(self) -> None:
        self.assertEqual(m.cert_id_arg("42"), 42)
        for bad in ("abc", "0", "-3"):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    m.cert_id_arg(bad)


# ---------------------------------------------------------------------------
# v2.2: --valid-only filtering
# ---------------------------------------------------------------------------


VALIDITY_ROWS = [
    {  # expired - dropped by --valid-only
        "id": 1,
        "issuer_name": "C=US, O=Test, CN=expired",
        "name_value": "expired.example.com",
        "common_name": "expired.example.com",
        "not_before": "2020-01-01T00:00:00",
        "not_after": "2020-04-01T00:00:00",
        "sha256": "01" * 32,
    },
    {  # currently valid - kept
        "id": 2,
        "issuer_name": "C=US, O=Test, CN=live",
        "name_value": "live.example.com",
        "common_name": "live.example.com",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2099-01-01T00:00:00",
        "sha256": "02" * 32,
    },
    {  # not yet valid - dropped
        "id": 3,
        "issuer_name": "C=US, O=Test, CN=future",
        "name_value": "future.example.com",
        "common_name": "future.example.com",
        "not_before": "2098-01-01T00:00:00",
        "not_after": "2099-01-01T00:00:00",
        "sha256": "03" * 32,
    },
    {  # unknown dates - kept (absence of evidence)
        "id": 4,
        "issuer_name": None,
        "name_value": "nodate.example.com",
        "common_name": "nodate.example.com",
        "not_before": None,
        "not_after": None,
        "sha256": "04" * 32,
    },
]


class ValidOnlyTests(unittest.TestCase):
    def test_valid_only_filters_expired_and_future(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--valid-only", "--no-color",
             "--retries", "0", "--no-history"]
        )
        with mock.patch.object(
            m, "http_get", return_value=json.dumps(VALIDITY_ROWS).encode()
        ), mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("live.example.com", text)
        self.assertIn("nodate.example.com", text)
        self.assertNotIn("expired.example.com", text)
        self.assertNotIn("future.example.com", text)

    def test_without_flag_expired_names_are_shown(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--no-color", "--retries", "0",
             "--no-history"]
        )
        with mock.patch.object(
            m, "http_get", return_value=json.dumps(VALIDITY_ROWS).encode()
        ), mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("expired.example.com", out.getvalue())

    def test_record_is_currently_valid_helper(self) -> None:
        now = m.datetime(2026, 6, 1, tzinfo=m.timezone.utc)

        def rec(not_before, not_after):
            return m.CertRecord(
                name="x.example.com", base="example.com", wildcard=False,
                source="crt.sh", observed_at="2026-01-01T00:00:00+00:00",
                not_before=not_before, not_after=not_after,
            )

        self.assertTrue(m.record_is_currently_valid(rec(None, None), now))
        self.assertTrue(m.record_is_currently_valid(
            rec("2026-01-01T00:00:00", "2026-12-01T00:00:00"), now))
        self.assertFalse(m.record_is_currently_valid(
            rec(None, "2026-01-01T00:00:00"), now))   # expired
        self.assertFalse(m.record_is_currently_valid(
            rec("2026-12-01T00:00:00", None), now))   # not yet issued


# ---------------------------------------------------------------------------
# v2.2: diff command
# ---------------------------------------------------------------------------


class DiffTests(unittest.TestCase):
    @staticmethod
    def _snapshot(path: Path, names: list[str]) -> None:
        payload = {
            "generated_at": "2026-01-01T00:00:00+00:00",
            "tool": "ct-monitor/test",
            "results": {
                "example.com": {
                    "count": len(names),
                    "names": [{"name": n, "wildcard": n.startswith("*.")}
                              for n in names],
                }
            },
        }
        path.write_text(json.dumps(payload), encoding="utf-8")

    def test_diff_against_json_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "snap.json"
            # Baseline: one name that still exists + one the scan won't return
            self._snapshot(
                snap, ["example.com", "ghost.example.com"]
            )
            ui, out, _ = plain_ui()
            args = parse(
                ["diff", "example.com", "--against", str(snap),
                 "--no-color", "--retries", "0", "--no-history"]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("Diff: example.com", text)
            self.assertIn("ghost.example.com", text)   # gone
            self.assertIn("api.example.com", text)     # added
            self.assertNotIn("notexample.com", text)
            self.assertIn("Diff summary", text)
            self.assertIn("Added", text)

    def test_diff_against_history_and_fail_on_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com",
                    [m.NameEntry(
                        name="app.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-11-01T10:00:00+00:00",
                    )],
                )
            ui, out, _ = plain_ui()
            args = parse(
                ["diff", "example.com", "--fail-on-diff",
                 "--retries", "0", "--db", str(db_path), "--no-color"]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, m.EXIT_NEW_NAMES)
            text = out.getvalue()
            self.assertIn("local history", text)
            self.assertIn("Diff summary", text)
            self.assertIn("api.example.com", text)     # added
            self.assertNotIn("app.example.com", text)  # matched baseline

    def test_diff_no_differences_with_fail_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "snap.json"
            # First run: export the scan, then diff against that snapshot.
            ui1, _, _ = plain_ui()
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                args1 = parse(
                    ["scan", "example.com", "--no-color", "--retries", "0",
                     "--no-history", "-o", str(snap), "-f", "json"]
                )
                self.assertEqual(m.run(args1, ui1), 0)

            ui2, out2, _ = plain_ui()
            args2 = parse(
                ["diff", "example.com", "--against", str(snap),
                 "--fail-on-diff", "--no-color", "--retries", "0",
                 "--no-history"]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args2, ui2)
            self.assertEqual(rc, 0)
            self.assertIn("no differences", out2.getvalue())

    def test_diff_missing_baseline_file(self) -> None:
        ui, _, _ = plain_ui()
        args = parse(
            ["diff", "example.com", "--against", "/nonexistent/snap.json",
             "--no-color", "--retries", "0", "--no-history"]
        )
        with self.assertRaises(m.CTError) as ctx:
            m.run(args, ui)
        self.assertIn("baseline file not found", str(ctx.exception))

    def test_load_snapshot_txt_and_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            txt = Path(tmp) / "snap.txt"
            txt.write_text(
                "# ct_monitor export\n"
                "## example.com (2 names; source: crt.sh)\n"
                "example.com\n"
                "*.example.com\n",
                encoding="utf-8",
            )
            snap = m.load_snapshot(str(txt))
            self.assertEqual(
                snap["example.com"], {"example.com", "*.example.com"}
            )

            csv_path = Path(tmp) / "snap.csv"
            csv_path.write_text(
                "domain,name,wildcard\n"
                "example.com,api.example.com,false\n"
                "example.com,www.example.com,false\n",
                encoding="utf-8",
            )
            snap_csv = m.load_snapshot(str(csv_path))
            self.assertEqual(
                snap_csv["example.com"],
                {"api.example.com", "www.example.com"},
            )


# ---------------------------------------------------------------------------
# v2.2: export to stdout (-o -)
# ---------------------------------------------------------------------------


class ExportStdoutTests(unittest.TestCase):
    def test_export_command_stdout_is_pipe_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com",
                    [m.NameEntry(
                        name="app.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-12-01T10:00:00+00:00",
                    )],
                )
            ui, ui_out, _ = plain_ui()
            stdout = io.StringIO()
            with mock.patch.object(m, "make_ui", return_value=ui), \
                    redirect_stdout(stdout):
                rc = m.main(
                    ["export", "--db", str(db_path), "-o", "-", "-f", "json"]
                )
            self.assertEqual(rc, 0)
            data = json.loads(stdout.getvalue())
            self.assertIn("example.com", data["results"])
            self.assertNotIn("C T   M O N I T O R", stdout.getvalue())
            self.assertIn("Exported", ui_out.getvalue())


# ---------------------------------------------------------------------------
# v2.2: --log JSONL audit trail
# ---------------------------------------------------------------------------


class LogTests(unittest.TestCase):
    def test_watch_once_writes_jsonl_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            log_path = Path(tmp) / "new.jsonl"
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com",
                    [m.NameEntry(
                        name="app.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-11-01T10:00:00+00:00",
                    )],
                )
            ui, _, _ = plain_ui()
            args = parse(
                ["watch", "example.com", "--once", "--fail-on-new",
                 "--log", str(log_path), "--retries", "0",
                 "--db", str(db_path), "--no-color"]
            )
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, m.EXIT_NEW_NAMES)
            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertTrue(lines)
            events = [json.loads(line) for line in lines]
            names = {e["name"] for e in events}
            self.assertIn("api.example.com", names)
            self.assertNotIn("app.example.com", names)  # not new
            for event in events:
                self.assertEqual(event["event"], "new_name")
                self.assertEqual(event["domain"], "example.com")
                self.assertTrue(event["ts"])

    def test_log_untouched_when_no_new_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            log_path = Path(tmp) / "new.jsonl"
            ui, _, _ = plain_ui()
            args = parse(
                ["watch", "example.com", "--once",
                 "--log", str(log_path), "--retries", "0",
                 "--db", str(db_path), "--no-color"]
            )
            # First run: baseline, nothing new -> no log file.
            with mock.patch.object(m, "http_get", fake_http_static), \
                    mock.patch.object(m.time, "sleep"):
                rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            self.assertFalse(log_path.exists())


# ---------------------------------------------------------------------------
# v2.2: stats issuer breakdown
# ---------------------------------------------------------------------------


class StatsIssuerTests(unittest.TestCase):
    def test_stats_shows_top_issuers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            now = m.datetime.now(m.timezone.utc)
            observed = (now - m.timedelta(hours=1)).isoformat(
                timespec="seconds"
            )
            with m.HistoryDB(db_path) as db:
                db.record_entries("example.com", [
                    m.NameEntry(
                        name="a.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at=observed,
                        issuer="C=US, O=Let's Encrypt, CN=R11",
                    ),
                    m.NameEntry(
                        name="b.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at=observed,
                        issuer="C=US, O=Let's Encrypt, CN=R11",
                    ),
                    m.NameEntry(
                        name="c.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at=observed,
                        issuer="C=US, O=Google Trust Services, CN=WE2",
                    ),
                ])
            ui, out, _ = plain_ui()
            args = parse(["stats", "--db", str(db_path), "--no-color"])
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("Top issuers", text)
            self.assertIn("Let's Encrypt", text)
            self.assertIn("Google Trust Services", text)
            # Sorted by count: Let's Encrypt (2) before Google (1).
            self.assertLess(
                text.index("Let's Encrypt"), text.index("Google Trust")
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ---------------------------------------------------------------------------
# v2.3: Cert Spotter source + --source auto
# ---------------------------------------------------------------------------

CERTSPOTTER_ROWS = [
    {
        "id": 501,
        "dns_names": ["example.com", "*.example.com", "app.example.com"],
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2026-04-01T00:00:00+00:00",
        "issuer": {"name": "C=US, O=Let's Encrypt, CN=R11"},
    },
    {
        "id": 502,
        "dns_names": ["api.example.com", "notexample.com"],
        "not_before": "2026-02-01T00:00:00+00:00",
        "not_after": "2026-05-01T00:00:00+00:00",
        "issuer": "C=US, O=Google Trust Services, CN=WE2",
    },
    {  # no dns_names / issuer at all - must be skipped gracefully
        "id": 503,
        "dns_names": [],
    },
]


def fake_certspotter_http(url: str, timeout: float) -> bytes:
    if "certspotter" in url:
        return json.dumps(CERTSPOTTER_ROWS).encode()
    query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["q"][0]
    return json.dumps(rows_for_query(query)).encode()


def fake_crtsh_down(url: str, timeout: float) -> bytes:
    if "certspotter" in url:
        return json.dumps(CERTSPOTTER_ROWS).encode()
    raise urllib.error.URLError("crt.sh is down")


class CertSpotterSourceTests(unittest.TestCase):
    def test_build_url(self) -> None:
        url = m.CertSpotterSource().build_url("example.com")
        self.assertIn("api.certspotter.com/v1/issuances", url)
        self.assertIn("domain=example.com", url)
        self.assertIn("include_subdomains=true", url)
        self.assertIn("expand=dns_names", url)
        url2 = m.CertSpotterSource().build_url("example.com", after="42")
        self.assertIn("after=42", url2)

    def test_fetch_parses_and_filters(self) -> None:
        ui, _, _ = plain_ui()
        with mock.patch.object(m, "http_get", fake_certspotter_http):
            records = m.CertSpotterSource().fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        names = {r.name for r in records}
        self.assertIn("example.com", names)
        self.assertIn("*.example.com", names)
        self.assertIn("api.example.com", names)
        self.assertNotIn("notexample.com", names)  # lookalike filtered
        for record in records:
            self.assertEqual(record.source, "certspotter")
            self.assertTrue(record.observed_at)
        # issuer from dict form and str form
        issuers = {r.issuer for r in records if r.issuer}
        self.assertTrue(any("Let's Encrypt" in i for i in issuers))
        self.assertTrue(any("Google Trust" in i for i in issuers))
        # single page (3 rows < PAGE_SIZE) stops without a cursor request
        ids = {r.cert_id for r in records}
        self.assertEqual(ids, {"501", "502"})

    def test_fetch_paginates_with_cursor(self) -> None:
        ui, _, _ = plain_ui()
        page1 = [
            {
                "id": i,
                "dns_names": [f"n{i}.example.com"],
                "not_before": "2026-01-01T00:00:00+00:00",
                "not_after": "2026-04-01T00:00:00+00:00",
            }
            for i in range(m.CertSpotterSource.PAGE_SIZE)
        ]
        page2 = [
            {
                "id": 999,
                "dns_names": ["last.example.com"],
                "not_before": "2026-01-01T00:00:00+00:00",
                "not_after": "2026-04-01T00:00:00+00:00",
            }
        ]
        calls: list[str] = []

        def fake_http(url: str, timeout: float) -> bytes:
            calls.append(url)
            if "after=" in url:
                return json.dumps(page2).encode()
            return json.dumps(page1).encode()

        with mock.patch.object(m, "http_get", fake_http), \
                mock.patch.object(m.time, "sleep"):
            records = m.CertSpotterSource().fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        self.assertEqual(len(records), m.CertSpotterSource.PAGE_SIZE + 1)
        self.assertEqual(len(calls), 2)
        self.assertIn("after=", calls[1])

    def test_rate_limit_mid_pagination_keeps_partial(self) -> None:
        ui, out, _ = plain_ui()
        page1 = [
            {
                "id": i,
                "dns_names": [f"n{i}.example.com"],
                "not_before": "2026-01-01T00:00:00+00:00",
                "not_after": "2026-04-01T00:00:00+00:00",
            }
            for i in range(m.CertSpotterSource.PAGE_SIZE)
        ]

        def fake_http(url: str, timeout: float) -> bytes:
            if "after=" in url:
                raise http_error(429, b"slow down")
            return json.dumps(page1).encode()

        with mock.patch.object(m, "http_get", fake_http):
            records = m.CertSpotterSource().fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        self.assertEqual(len(records), m.CertSpotterSource.PAGE_SIZE)
        self.assertIn("stopped early", out.getvalue())

    def test_first_page_failure_raises(self) -> None:
        ui, _, _ = plain_ui()
        with mock.patch.object(
            m, "http_get", side_effect=urllib.error.URLError("nope")
        ):
            with self.assertRaises(m.CTError):
                m.CertSpotterSource().fetch(
                    "example.com", timeout=5.0, retries=0, ui=ui
                )


class AutoSourceTests(unittest.TestCase):
    def test_registry_lists_all_sources(self) -> None:
        self.assertEqual(m.get_source("crt.sh").name, "crt.sh")
        self.assertEqual(m.get_source("certspotter").name, "certspotter")
        self.assertIsInstance(m.get_source("auto"), m.AutoSource)
        with self.assertRaises(m.CTError):
            m.get_source("nope")

    def test_sources_command_lists_three(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(["sources", "--no-color"])
        rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("crt.sh", text)
        self.assertIn("certspotter", text)
        self.assertIn("auto", text)
        self.assertIn("(default)", text)

    def test_auto_uses_crtsh_when_healthy(self) -> None:
        ui, out, _ = plain_ui()
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            records = m.get_source("auto").fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        self.assertTrue(records)
        self.assertEqual(records[0].source, "crt.sh")
        self.assertIn("trying crt.sh", out.getvalue())
        self.assertNotIn("failed for example.com", out.getvalue())

    def test_auto_falls_back_to_certspotter(self) -> None:
        ui, out, _ = plain_ui()
        with mock.patch.object(m, "http_get", fake_crtsh_down), \
                mock.patch.object(m.time, "sleep"):
            records = m.get_source("auto").fetch(
                "example.com", timeout=5.0, retries=0, ui=ui
            )
        self.assertTrue(records)
        self.assertEqual(records[0].source, "certspotter")
        self.assertIn("failed for example.com", out.getvalue())
        self.assertIn("trying certspotter", out.getvalue())

    def test_auto_scan_reports_real_source(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--source", "auto", "--no-color",
             "--retries", "0", "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_crtsh_down), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0, out.getvalue())
        text = out.getvalue()
        self.assertIn("Source: certspotter", text)   # table footer
        self.assertIn("certspotter", text)           # summary shows real source

    def test_auto_lookup_uses_crtsh(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["lookup", "--sha256", "aa" * 32, "--source", "auto",
             "--no-color", "--retries", "0"]
        )
        with mock.patch.object(
            m, "http_get", return_value=json.dumps(LOOKUP_ROWS).encode()
        ) as http:
            rc = m.run(args, ui)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("app.example.com", out.getvalue())
        self.assertIn("sha256=", http.call_args[0][0])

    def test_certspotter_lookup_rejected(self) -> None:
        ui, _, _ = plain_ui()
        args = parse(
            ["lookup", "--sha256", "aa" * 32, "--source", "certspotter",
             "--no-color", "--retries", "0"]
        )
        with self.assertRaises(m.CTError) as ctx:
            m.run(args, ui)
        self.assertIn("does not support fingerprint lookup", str(ctx.exception))

    def test_scan_source_choice_validation(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["scan", "example.com", "--source", "bogus"])
        args = parse(["scan", "example.com", "--source", "certspotter"])
        self.assertEqual(args.source, "certspotter")


# ---------------------------------------------------------------------------
# v2.3: --exclude
# ---------------------------------------------------------------------------


class ExcludeTests(unittest.TestCase):
    def test_scan_exclude_filters_names(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--exclude", r"^www\.", "--no-color",
             "--retries", "0", "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertNotIn("www.example.com", text)
        self.assertIn("api.example.com", text)
        self.assertIn("example.com", text)

    def test_grep_plus_exclude(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--grep", r"^(api|www)\.",
             "--exclude", r"^www\.", "--no-color", "--retries", "0",
             "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("api.example.com", text)      # matches grep
        self.assertNotIn("www.example.com", text)   # excluded
        self.assertNotIn("mail.example.com", text)  # fails grep

    def test_exclude_everything_message(self) -> None:
        ui, out, _ = plain_ui()
        args = parse(
            ["scan", "example.com", "--exclude", r".", "--no-color",
             "--retries", "0", "--no-history"]
        )
        with mock.patch.object(m, "http_get", fake_http_static), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        self.assertEqual(rc, 0)
        self.assertIn("every certificate name was excluded", out.getvalue())

    def test_invalid_exclude_rejected_at_parse_time(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["scan", "example.com", "--exclude", "["])


# ---------------------------------------------------------------------------
# v2.3: watch --max-cycles
# ---------------------------------------------------------------------------


class MaxCyclesTests(unittest.TestCase):
    def _run_watch(self, extra: list[str], http) -> tuple[int, str]:
        ui, out, _ = plain_ui()
        args = parse(
            ["watch", "example.com", "--interval", "60", "--retries", "0",
             "--no-history", "--no-color", *extra]
        )
        with mock.patch.object(m, "http_get", http), \
                mock.patch.object(m.time, "sleep"):
            rc = m.run(args, ui)
        return rc, out.getvalue()

    def test_stops_after_max_cycles(self) -> None:
        calls = {"n": 0}

        def fake_http(url: str, timeout: float) -> bytes:
            calls["n"] += 1
            return fake_http_static(url, timeout)

        rc, text = self._run_watch(["--max-cycles", "2"], fake_http)
        self.assertEqual(rc, 0, text)
        self.assertIn("Baseline: example.com", text)
        self.assertIn("Reached --max-cycles (2 cycle(s))", text)
        self.assertIn("no new names", text)  # second cycle ran
        # 2 cycles x 2 query patterns
        self.assertEqual(calls["n"], 4)

    def test_max_cycles_one_is_baseline_only(self) -> None:
        calls = {"n": 0}

        def fake_http(url: str, timeout: float) -> bytes:
            calls["n"] += 1
            return fake_http_static(url, timeout)

        rc, text = self._run_watch(["--max-cycles", "1"], fake_http)
        self.assertEqual(rc, 0, text)
        self.assertIn("Baseline: example.com", text)
        self.assertNotIn("no new names", text)
        self.assertEqual(calls["n"], 2)

    def test_max_cycles_with_fail_on_new_exits_10(self) -> None:
        calls = {"n": 0}

        def fake_http(url: str, timeout: float) -> bytes:
            calls["n"] += 1
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(url).query
            )["q"][0]
            cycle = (calls["n"] - 1) // 2
            if query.startswith("%"):
                rows = list(SUBS_ROWS)
                if cycle >= 1:
                    rows.append(NEW_ROW)
            else:
                rows = list(BARE_ROWS)
            return json.dumps(rows).encode()

        rc, text = self._run_watch(
            ["--max-cycles", "3", "--fail-on-new"], fake_http
        )
        self.assertEqual(rc, m.EXIT_NEW_NAMES, text)
        self.assertIn("Reached --max-cycles", text)
        self.assertIn("newly discovered", text)

    def test_max_cycles_no_new_exits_0(self) -> None:
        rc, text = self._run_watch(
            ["--max-cycles", "3", "--fail-on-new"], fake_http_static
        )
        self.assertEqual(rc, 0, text)
        self.assertIn("Reached --max-cycles", text)

    def test_fail_on_new_requires_once_or_max_cycles(self) -> None:
        ui, _, _ = plain_ui()
        args = parse(
            ["watch", "example.com", "--fail-on-new", "--retries", "0",
             "--no-history", "--no-color"]
        )
        with self.assertRaises(m.CTError) as ctx:
            m.run(args, ui)
        self.assertIn("--fail-on-new requires --once", str(ctx.exception))

    def test_max_cycles_validation(self) -> None:
        with self.assertRaises(SystemExit):
            parse(["watch", "example.com", "--max-cycles", "0"])
        with self.assertRaises(SystemExit):
            parse(["watch", "example.com", "--max-cycles", "abc"])


# ---------------------------------------------------------------------------
# v2.3: history --prune / --dry-run
# ---------------------------------------------------------------------------


class PruneTests(unittest.TestCase):
    @staticmethod
    def _seed(db_path: Path) -> None:
        with m.HistoryDB(db_path) as db:
            db.record_entries(
                "example.com",
                [
                    m.NameEntry(
                        name="old.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-12-01T10:00:00+00:00",
                    ),
                    m.NameEntry(
                        name="new.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-12-01T10:00:00+00:00",
                    ),
                ],
            )
            # Age only the first observation.
            db.conn.execute(
                "UPDATE observations SET last_seen = ?, first_seen = ? "
                "WHERE name = 'old.example.com'",
                ("2020-01-01T00:00:00+00:00", "2020-01-01T00:00:00+00:00"),
            )
            db.conn.commit()

    def test_prune_removes_stale_observations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            ui, out, _ = plain_ui()
            args = parse(
                ["history", "--prune", "30d", "--db", str(db_path),
                 "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn("Pruned 1 observation(s)", out.getvalue())
            with m.HistoryDB(db_path) as db:
                self.assertEqual(
                    db.known_names("example.com"), {"new.example.com"}
                )
                overview = db.domains_overview()
            self.assertEqual(len(overview), 1)

    def test_dry_run_reports_but_keeps_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            ui, out, _ = plain_ui()
            args = parse(
                ["history", "--prune", "30d", "--dry-run", "--db",
                 str(db_path), "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn("Dry run: would prune 1 observation(s)",
                         out.getvalue())
            with m.HistoryDB(db_path) as db:
                self.assertEqual(
                    db.known_names("example.com"),
                    {"old.example.com", "new.example.com"},
                )

    def test_dry_run_requires_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            ui, _, _ = plain_ui()
            args = parse(
                ["history", "--dry-run", "--db", str(db_path), "--no-color"]
            )
            with self.assertRaises(m.CTError) as ctx:
                m.run(args, ui)
            self.assertIn("--dry-run requires --prune", str(ctx.exception))

    def test_prune_nothing_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "example.com",
                    [m.NameEntry(
                        name="app.example.com", base="example.com",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-12-01T10:00:00+00:00",
                    )],
                )
            ui, out, _ = plain_ui()
            args = parse(
                ["history", "--prune", "365d", "--db", str(db_path),
                 "--no-color"]
            )
            rc = m.run(args, ui)
            self.assertEqual(rc, 0)
            self.assertIn("Pruned 0 observation(s)", out.getvalue())

    def test_db_prune_counts_domains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hist.db"
            self._seed(db_path)
            with m.HistoryDB(db_path) as db:
                db.record_entries(
                    "stale.org",
                    [m.NameEntry(
                        name="a.stale.org", base="stale.org",
                        wildcard=False, certs=1, source="crt.sh",
                        observed_at="2026-12-01T10:00:00+00:00",
                    )],
                )
                db.conn.execute(
                    "UPDATE observations SET last_seen = ? WHERE name = "
                    "'a.stale.org'",
                    ("2020-01-01T00:00:00+00:00",),
                )
                db.conn.commit()
                obs, doms = db.prune("2026-01-01T00:00:00+00:00")
                self.assertEqual(obs, 2)   # old.example.com + a.stale.org
                self.assertEqual(doms, 1)  # stale.org fully emptied
                self.assertEqual(
                    db.known_names("example.com"), {"new.example.com"}
                )
                self.assertEqual(db.known_names("stale.org"), set())
                self.assertNotIn(
                    "stale.org", [r["domain"] for r in db.domains_overview()]
                )


# ---------------------------------------------------------------------------
# v2.3: HTML export
# ---------------------------------------------------------------------------


class HtmlExportTests(unittest.TestCase):
    def _results(self) -> dict[str, list[m.NameEntry]]:
        return {
            "example.com": [
                m.NameEntry(
                    name="example.com",
                    base="example.com",
                    wildcard=False,
                    certs=2,
                    source="crt.sh",
                    observed_at="2026-12-01T10:00:00+00:00",
                    issuer="C=US, O=Evil <script>alert(1)</script>, CN=x",
                    not_before="2026-01-01T00:00:00+00:00",
                    not_after="2026-04-01T00:00:00+00:00",
                    cert_id="424242",
                ),
                m.NameEntry(
                    name="*.example.com",
                    base="example.com",
                    wildcard=True,
                    certs=1,
                    source="crt.sh",
                    observed_at="2026-12-01T10:00:00+00:00",
                ),
            ]
        }

    def test_html_structure_and_escaping(self) -> None:
        text = m.render_export("html", self._results())
        self.assertIn("<!DOCTYPE html>", text)
        self.assertIn("<html lang=\"en\">", text)
        self.assertIn("example.com", text)
        self.assertIn("*.example.com", text)
        self.assertIn(m.DISCLAIMER[:30], text.replace("&#x27;", "'"))
        # hostile issuer content is escaped, never emitted raw
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertNotIn("\x1b", text)

    def test_resolve_format_infers_html(self) -> None:
        args = parse(["scan", "example.com", "-o", "report.html"])
        self.assertEqual(m.resolve_format(args), "html")

    def test_export_results_writes_html_file(self) -> None:
        ui, out, _ = plain_ui()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            m.export_results(self._results(), "html", str(path), ui)
            content = path.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", content)
            self.assertIn("Exported 2 name(s)", out.getvalue())

    def test_load_snapshot_rejects_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "snap.html"
            path.write_text("<!DOCTYPE html><html></html>", encoding="utf-8")
            with self.assertRaises(m.CTError) as ctx:
                m.load_snapshot(str(path))
            self.assertIn("HTML exports cannot be used", str(ctx.exception))

    def test_export_format_choices_include_html(self) -> None:
        args = parse(["scan", "example.com", "-o", "x.html"])
        self.assertEqual(m.resolve_format(args), "html")
        with self.assertRaises(SystemExit):
            parse(["scan", "example.com", "-f", "pdf"])
