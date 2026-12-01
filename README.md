# CT Monitor — Passive Certificate Transparency Monitor

![CT Monitor logo](logo.png)

**v2.1.0** — a passive, stdlib-first CLI that discovers certificate names for
your domains from public Certificate Transparency (CT) logs, monitors them for
new discoveries, and keeps a local SQLite history.

- **Passive only** — CT log queries, no DNS brute forcing, no port scanning,
  no crawling, no exploitation.
- **Respects source limits** — polite pacing between queries, retries with
  exponential backoff on 429/timeouts, never hammers the source.
- **Plain `python3`** — stdlib only; Rich is an *optional* pretty-printer.

## New in v2.1

| Feature | What it does |
| --- | --- |
| `watch --once --fail-on-new` | Single scripted check; exit code **10** when new names appear (cron/CI friendly) |
| `--grep REGEX` | Filter scan/watch output to names matching a regular expression |
| `-o -` | Export JSON/CSV/TXT to **stdout** while all UI chatter moves to stderr — pipe-clean |
| `expiry` | Certificates in local history expiring (or expired) within N days, most urgent first |
| `stats` | History totals + names added in the last 7 days |
| `lookup --sha256 HEX` | Fetch one certificate by fingerprint and show **all** of its names + details |
| `history --since PERIOD` | Only names first seen within `7d`, `24h`, `30m`, `2w`, … |

## Kali Linux quick start

```bash
# 1. Optional but recommended: Rich pretty output
sudo apt install -y python3-rich
#    (no apt? fallback: pip install --break-system-packages rich)

# 2. Run — stdlib only otherwise
python3 ct_monitor.py example.com
```

No API keys, no accounts, no credentials — CT logs are public.

## Commands

```
scan      scan domains once for CT names (default command)
watch     poll periodically; report only newly observed names
history   view locally stored observations
export    export stored history to txt/json/csv
lookup    fetch one certificate by SHA-256 fingerprint
expiry    show history certificates expiring soon
stats     summary statistics for local history
sources   list available public CT sources
```

`python3 ct_monitor.py example.com` still works — a bare domain is treated as
`scan`.

### Scan

```bash
python3 ct_monitor.py example.com other.org
python3 ct_monitor.py scan --domains-file domains.txt
python3 ct_monitor.py scan example.com --grep '^api'        # only api.* names
python3 ct_monitor.py scan example.com --watch --interval 300
```

Useful options: `--timeout SECONDS`, `--retries N` (backoff on 429/timeouts),
`--source crt.sh`, `--no-history`, `--db PATH`, `-o FILE`, `-f txt|json|csv`.

### Watch (continuous and one-shot)

```bash
# Continuous: prints only names not seen before (green); Ctrl+C exits cleanly
python3 ct_monitor.py watch example.com --interval 300

# One-shot for scripts/CI: baseline first run, report new names after that
python3 ct_monitor.py watch example.com --once --fail-on-new
echo $?    # 10 = new names found, 0 = clean, 1 = error
```

`watch --once` compares against your local history (it establishes a baseline
when a domain has no history yet). `--fail-on-new` requires `--once`.

### Pipe-clean exports (`-o -`)

With `-o -` every banner, table, and status line moves to **stderr**, so stdout
carries only the exported data:

```bash
python3 ct_monitor.py scan example.com -o - --format json | jq '.results'
python3 ct_monitor.py scan example.com -o - --format csv  | column -s, -t
```

### History, expiry, stats

```bash
python3 ct_monitor.py history example.com                 # all known names
python3 ct_monitor.py history example.com --since 7d      # first seen ≤ 7 days
python3 ct_monitor.py expiry --days 30                    # expiring soon
python3 ct_monitor.py expiry example.com --days 7         # per-domain
python3 ct_monitor.py stats                               # totals + recent adds
python3 ct_monitor.py export example.com -o names.json
```

History is stored in SQLite at `~/.local/share/ctmonitor/ctmonitor.db`
(override with `--db PATH`, disable with `--no-history`).

### Fingerprint lookup

```bash
python3 ct_monitor.py lookup --sha256 <64-hex-characters>
```

Shows every name on that exact certificate (no domain filter — a fingerprint
identifies one certificate) plus issuer, validity window, and cert ID.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (including Ctrl+C during watch) |
| 1 | Error (network, rate limited, malformed response, history failure) |
| 2 | Usage error (bad domain, interval, regex, fingerprint, output path) |
| 10 | New names found — `watch --once --fail-on-new` |
| 130 | Interrupted (SIGINT outside watch) |

## Output & colors

- Rich output when installed: cyan headings, green new findings, amber
  wildcards/warnings, red errors/expiry ≤ 7 days.
- Colors disable automatically on `--no-color`, `NO_COLOR=1`, or when output
  is redirected/piped.
- Without Rich (or with `--no-color`) everything prints as clean aligned plain
  text — install Rich with `sudo apt install -y python3-rich`.
- TXT/JSON/CSV exports are always ANSI-free plain strings.

## Rate limits & ethics

CT Monitor sends a handful of read-only queries to public CT logs with a
polite pause between them and exponential backoff on 429/timeouts. It does not
bypass rate limits, does not brute-force DNS, does not scan ports, and does not
crawl websites. Use it only on domains you own or are authorized to monitor.

## Testing

```bash
python3 -m unittest test_ct_monitor -v
```

69 tests — all network mocked (no real CT queries), covering normalization,
aggregation, HTTP error paths, exports, SQLite history, every command,
validation, and the v2.1 features (grep, stdout export, watch-once exit 10,
expiry, stats, lookup, `--since`).

## Sample output

Rich scan (colors auto-off when piped; `COLUMNS=100`):

```text
╭─────────────────────────────── ct_monitor v2.1.0 ────────────────────────────────╮
│                                       C T   M O N I T O R                        │
│                             Passive Certificate Transparency Monitor             │
╰──────────────────────────────────────────────────────────────────────────────────╯
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
                                    example.com

  Name               W   Issuer          Valid from   Valid until   Certs   ID
 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  example.com        -   Let's Encrypt   2026-10-01   2027-01-01        1   424242
  *.example.com      *   Let's Encrypt   2026-10-01   2027-01-01        1   424242
  api.example.com    -   Let's Encrypt   2026-10-01   2027-02-08        2   424242
  app.example.com    -   Let's Encrypt   2026-10-01   2027-01-01        1   424242
  mail.example.com   -   Let's Encrypt   2026-10-01   2027-01-01        1   424242
  www.example.com    -   Let's Encrypt   2026-10-01   2027-01-01        1   424242

       Source: crt.sh  |  Observed: 2026-12-01 10:58:21 UTC  |  * = wildcard
╭─ Scan summary ───────────────────────────────────────────────────────────────────╮
│ Source: crt.sh                                                                   │
│ Observed: 2026-12-01 10:58:21 UTC                                                │
│ Domains: 1                                                                       │
│ Names: 6 (1 wildcard)                                                            │
│ example.com: 6 names (1 wildcard)                                                │
╰──────────────────────────────────────────────────────────────────────────────────╯
╭─ notes & links ──────────────────────────────────────────────────────────────────╮
│ Note: CT records are public records and may be incomplete; they do not prove that │
│ a domain is currently live or controlled by the user.                            │
│                                                                                  │
│ GitHub: https://github.com/mrdineshpathro                                        │
│ Instagram: https://www.instagram.com/mr_dineshpatro                              │
│ Buy me a coffee: https://buymeacoffee.com/mrdineshpathro                         │
╰──────────────────────────────────────────────────────────────────────────────────╯
```

`watch --once --fail-on-new` (plain UI, exit code 10):

```text
==============================================================
  C T   M O N I T O R
  Passive Certificate Transparency Monitor v2.1.0
==============================================================
[*] Single check: crt.sh for 1 domain(s) ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] example.com: 5 newly discovered name(s):

  example.com
  Name              W  Issuer         Valid from  Valid until  Certs  ID
  ----------------  -  -------------  ----------  -----------  -----  ------
  example.com       -  Let's Encrypt  2026-10-01  2027-01-01   1      424242
  *.example.com     *  Let's Encrypt  2026-10-01  2027-01-01   1      424242
  api.example.com   -  Let's Encrypt  2026-10-01  2027-02-08   2      424242
  mail.example.com  -  Let's Encrypt  2026-10-01  2027-01-01   1      424242
  www.example.com   -  Let's Encrypt  2026-10-01  2027-01-01   1      424242
  Source: crt.sh  |  Observed: 2026-12-01 10:49:03 UTC  |  green = new  |  * = wildcard

--------------------------------------------------------------
Note: CT records are public records and may be incomplete;
they do not prove that a domain is currently live or
controlled by the user.
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Buy me a coffee: https://buymeacoffee.com/mrdineshpathro
```

`expiry --days 30` (plain UI):

```text
  Expiring certificates
  Domain       Name                   Expires     Days  Issuer
  -----------  ---------------------  ----------  ----  -------------
  example.com  old.example.com        2026-11-21  -11   Let's Encrypt
  example.com  soon.example.com       2026-12-06  4     Let's Encrypt
  example.com  *.staging.example.com  2026-12-13  11    Let's Encrypt
  example.com  mid.example.com        2026-12-21  19    Let's Encrypt
  Window: next 30 day(s)  |  red <= 7 days, amber <= 30 days, negative = already expired

  Expiry summary
  ----------------------------------------------
  Window                next 30 day(s)
  Matches               4
  Already expired       1
  Expiring in <= 7 days 1
  Most urgent           example.com old.example.com (-11 days)
```

`lookup --sha256 …` (plain UI):

```text
[*] Looking up SHA-256 abab…ab on crt.sh ...
  query: sha256 fingerprint lookup

  Certificate abababababababab…
  Name                W  Issuer         Valid from  Valid until  Certs  ID
  ------------------  -  -------------  ----------  -----------  -----  ------
  api.example.com     -  Let's Encrypt  2026-10-01  2026-12-31   1      999001
  app.example.com     -  Let's Encrypt  2026-10-01  2026-12-31   1      999001
  portal.example.com  -  Let's Encrypt  2026-10-01  2026-12-31   1      999001
  Source: crt.sh  |  Observed: 2026-12-01 10:49:03 UTC

  Certificate details
  ----------------------------------------------
  SHA-256      abababababababababababababababababababababababababababababababab
  Issuer       C=US, O=Let's Encrypt, CN=R11
  Valid from   2026-10-01T00:00:00
  Valid until  2026-12-31T23:59:59
  Cert ID      999001
  Names        3
  Source       crt.sh
  Observed     2026-12-01 10:49:03 UTC
```

Pipe-clean JSON (`-o - --format json`):

```bash
$ python3 ct_monitor.py scan example.com -o - --format json | jq '.results | keys'
["example.com"]
```

## Important note

**CT records are public records and may be incomplete; they do not prove that
a domain is currently live or controlled by the user.** Logs can miss
subdomains, include revoked certificates, and lag issuance. Use CT Monitor
for passive discovery and monitoring only.

## Links

- GitHub: https://github.com/mrdineshpathro
- Instagram: https://www.instagram.com/mr_dineshpatro
- Buy me a coffee: https://buymeacoffee.com/mrdineshpathro

## License

MIT — see [LICENSE](LICENSE).
