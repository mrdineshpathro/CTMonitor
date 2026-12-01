# CT Monitor — Passive Certificate Transparency Monitor

![CT Monitor logo](logo.png)

**v2.3.0** — a passive, stdlib-first CLI that discovers certificate names for
your domains from public Certificate Transparency (CT) logs, monitors them for
new discoveries, and keeps a local SQLite history.

- **Passive only** — CT log queries, no DNS brute forcing, no port scanning,
  no crawling, no exploitation.
- **Respects source limits** — polite pacing between queries, retries with
  exponential backoff on 429/timeouts, never hammers the source.
- **Plain `python3`** — stdlib only; Rich is an *optional* pretty-printer.

## New in v2.3

| Feature | What it does |
| --- | --- |
| `--source certspotter` | Second CT source: SSLMate Cert Spotter (unexpired issuances; keyless ~10 req/hour) |
| `--source auto` | Try crt.sh first, **fall back to Cert Spotter** automatically on failure |
| `watch --max-cycles N` | Stop after N polling cycles — pairs with `--fail-on-new` for bounded CI runs (exit **10**) |
| `--exclude REGEX` | Hide names matching a regex (inverse of `--grep`) on scan/watch |
| `-f html` | Self-contained **HTML report** export — styled tables, escaped, no external assets |
| `history --prune PERIOD` | Delete observations not seen since `90d`, `30d`, … ; `--dry-run` previews the counts |

## New in v2.2

| Feature | What it does |
| --- | --- |
| `diff` | Compare a fresh scan against a saved export (`--against`) or your local history; `--fail-on-diff` exits **10** on differences |
| `lookup --id N` | Fetch one certificate by its crt.sh id (alternative to `--sha256`) |
| `--valid-only` | Keep only names on certificates inside their validity window (unknown dates are kept) |
| `export -o -` | Export history JSON/CSV/TXT to **stdout** — pipe-clean, UI goes to stderr |
| `watch --log FILE` | Append every newly discovered name to a local JSONL audit log |
| `stats` issuers | "Top issuers" breakdown added to the history statistics |

## New in v2.1

| Feature | What it does |
| --- | --- |
| `watch --once --fail-on-new` | Single scripted check; exit code **10** when new names appear (cron/CI friendly) |
| `--grep REGEX` | Filter scan/watch output to names matching a regular expression |
| `-o -` | Export scan results to stdout while all UI chatter moves to stderr |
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
export    export stored history to txt/json/csv/html (or '-' for stdout)
diff      compare a fresh scan against a snapshot or history
lookup    fetch one certificate by SHA-256 fingerprint or crt.sh id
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
python3 ct_monitor.py scan example.com --exclude '^test\.'  # hide test.* names
python3 ct_monitor.py scan example.com --valid-only         # skip expired certs
python3 ct_monitor.py scan example.com --watch --interval 300
python3 ct_monitor.py scan example.com --source auto        # crt.sh + fallback
python3 ct_monitor.py scan example.com -o report.html       # styled HTML report
```

Useful options: `--timeout SECONDS`, `--retries N` (backoff on 429/timeouts),
`--source crt.sh|certspotter|auto`, `--no-history`, `--db PATH`, `-o FILE`,
`-f txt|json|csv|html`.

### CT sources

```bash
python3 ct_monitor.py sources                 # list all three entries
python3 ct_monitor.py scan example.com --source certspotter
python3 ct_monitor.py scan example.com --source auto    # recommended fallback
```

- **crt.sh** (default) — full history, including expired certificates.
- **certspotter** — SSLMate Cert Spotter; only *unexpired* issuances, keyless
  tier allows ~10 requests/hour, paginates with `after=` (max 5 pages, keeps
  partial results if a later page is rate-limited).
- **auto** — tries crt.sh first and falls back to Cert Spotter on failure;
  the table footer and summary always show which source actually answered.
  `lookup` with `--source auto` uses crt.sh (fingerprint lookup is crt.sh-only).

`--valid-only` drops records that are provably outside their validity window
(expired or not yet issued). Records with unknown dates are **kept** — CT logs
may omit them, and absence of evidence is not evidence of expiry.

### Watch (continuous and one-shot)

```bash
# Continuous: prints only names not seen before (green); Ctrl+C exits cleanly
python3 ct_monitor.py watch example.com --interval 300

# One-shot for scripts/CI: baseline first run, report new names after that
python3 ct_monitor.py watch example.com --once --fail-on-new
echo $?    # 10 = new names found, 0 = clean, 1 = error

# Audit log: every new discovery appended as one JSON line
python3 ct_monitor.py watch example.com --once --log new-names.jsonl

# Bounded run for CI: baseline + 2 checks, exit 10 if anything new appeared
python3 ct_monitor.py watch example.com --max-cycles 3 --fail-on-new
echo $?    # 10 = new names found, 0 = clean, 1 = error
```

`watch --once` compares against your local history (it establishes a baseline
when a domain has no history yet). `--fail-on-new` requires `--once` or
`--max-cycles N` (the baseline cycle counts as one; `--max-cycles 1` is a
baseline-only run).

### Diff against a snapshot or history

```bash
# Save a snapshot today...
python3 ct_monitor.py scan example.com -o snap.json

# ...and see what changed next week (added / gone)
python3 ct_monitor.py diff example.com --against snap.json

# Or diff straight against your local history (default baseline)
python3 ct_monitor.py diff example.com --fail-on-diff
echo $?    # 10 = differences found
```

Baselines can be any previous export (`.json`, `.csv`, or `.txt`).
“Gone” means present in the baseline but not returned by this scan — CT query
results can vary between runs, so treat “gone” as “not seen this time”, not as
deletion.

### Pipe-clean exports (`-o -`)

With `-o -` every banner, table, and status line moves to **stderr**, so stdout
carries only the exported data — for both `scan` and `export`:

```bash
python3 ct_monitor.py scan example.com -o - --format json | jq '.results'
python3 ct_monitor.py export example.com -o - -f csv | column -s, -t
python3 ct_monitor.py scan example.com -o report.html   # styled HTML report
```

### History, expiry, stats

```bash
python3 ct_monitor.py history example.com                 # all known names
python3 ct_monitor.py history example.com --since 7d      # first seen ≤ 7 days
python3 ct_monitor.py expiry --days 30                    # expiring soon
python3 ct_monitor.py expiry example.com --days 7         # per-domain
python3 ct_monitor.py stats                               # totals, recent, issuers
python3 ct_monitor.py export example.com -o names.json
python3 ct_monitor.py history --prune 90d --dry-run   # preview stale rows
python3 ct_monitor.py history --prune 90d             # delete them
```

`--prune PERIOD` deletes observations not seen within the period (and any
domain left with none); `--dry-run` reports the counts without deleting.

History is stored in SQLite at `~/.local/share/ctmonitor/ctmonitor.db`
(override with `--db PATH`, disable with `--no-history`).

### Fingerprint / id lookup

```bash
python3 ct_monitor.py lookup --sha256 <64-hex-characters>
python3 ct_monitor.py lookup --id 123456
```

Shows every name on that exact certificate (no domain filter — one
certificate, all its SANs) plus issuer, validity window, and cert ID. Exactly
one of `--sha256` / `--id` is required.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (including Ctrl+C during watch) |
| 1 | Error (network, rate limited, malformed response, history failure) |
| 2 | Usage error (bad domain, interval, regex, fingerprint, output path) |
| 10 | New names / differences found — `watch --once`/`--max-cycles --fail-on-new`, `diff --fail-on-diff` |
| 130 | Interrupted (SIGINT outside watch) |

## Output & colors

- Rich output when installed: cyan headings, green new findings, amber
  wildcards/warnings, red errors/expiry ≤ 7 days.
- Colors disable automatically on `--no-color`, `NO_COLOR=1`, or when output
  is redirected/piped.
- Without Rich (or with `--no-color`) everything prints as clean aligned plain
  text — install Rich with `sudo apt install -y python3-rich`.
- TXT/JSON/CSV/HTML exports are always ANSI-free plain strings; HTML
  reports are self-contained (inline CSS, all values escaped).

## Rate limits & ethics

CT Monitor sends a handful of read-only queries to public CT logs with a
polite pause between them and exponential backoff on 429/timeouts. It does not
bypass rate limits, does not brute-force DNS, does not scan ports, and does not
crawl websites. Use it only on domains you own or are authorized to monitor.

## Testing

```bash
python3 -m unittest test_ct_monitor -v
```

117 tests — all network mocked (no real CT queries), covering normalization,
aggregation, HTTP error paths, exports (file, stdout, and HTML), SQLite
history, every command, validation, and the v2.1–v2.3 features (grep/exclude,
stdout export, watch-once exit 10, expiry, stats + issuers, lookup by
fingerprint and id, `--since`, `diff`, `--valid-only`, JSONL logging,
Cert Spotter + auto fallback, `--max-cycles`, `--prune`, HTML reports).

## Sample output

Rich scan (colors auto-off when piped; `COLUMNS=100`):

```text
╭─────────────────────────────── ct_monitor v2.3.0 ────────────────────────────────╮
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

`diff example.com --against snap.json` (plain UI):

```text
==============================================================
  C T   M O N I T O R
  Passive Certificate Transparency Monitor v2.2.0
==============================================================
[*] Diffing a fresh crt.sh scan against snap.json
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com

  Diff: example.com
  Change  Name
  ------  -----------------
  added   *.example.com
  added   api.example.com
  added   app.example.com
  added   mail.example.com
  added   www.example.com
  gone    ghost.example.com

  Diff summary
  ----------------------------------------------
  Source                    crt.sh
  Baseline                  snap.json
  Domains                   1
  Added                     5
  Gone (not seen this time) 1

--------------------------------------------------------------
Note: CT records are public records and may be incomplete;
they do not prove that a domain is currently live or
controlled by the user.
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Buy me a coffee: https://buymeacoffee.com/mrdineshpathro
```

`watch example.com --once --fail-on-new --log new-names.jsonl` writes one JSON
line per discovery (exit code 10):

```json
{"ts": "2026-12-01T11:28:47+00:00", "event": "new_name", "tool": "ct-monitor/2.2.0", "domain": "example.com", "name": "api.example.com", "wildcard": false, "source": "crt.sh", "certs": 2}
```

`stats` with the issuer breakdown (plain UI):

```text
  History statistics
  ----------------------------------------------
  Domains               1
  Names tracked         4 (0 wildcard)
  First observation     2026-12-01 11:28:47 UTC
  Last observation      2026-12-01 11:28:47 UTC
  Added in last 7 days  4

  New in the last 7 days
  Domain       Name                First seen
  -----------  ------------------  -----------------------
  example.com  example.com         2026-12-01 10:28:47 UTC
  example.com  api.example.com     2026-12-01 10:28:47 UTC
  example.com  mail.example.com    2026-12-01 10:28:47 UTC
  example.com  portal.example.com  2026-12-01 10:28:47 UTC

  Top issuers
  Issuer                 Names
  ---------------------  -----
  Let's Encrypt          3
  Google Trust Services  1
```

`scan example.com --valid-only` (plain UI) — expired name dropped, unknown
dates kept:

```text
  example.com
  Name              W  Issuer  Valid from  Valid until  Certs  ID
  ----------------  -  ------  ----------  -----------  -----  --
  live.example.com  -  Test    2026-01-01  2099-01-01   1      1
  Source: crt.sh  |  Observed: 2026-12-01 11:28:47 UTC
```

Pipe-clean JSON (`-o - --format json`):

```bash
$ python3 ct_monitor.py scan example.com -o - --format json | jq '.results | keys'
["example.com"]
```

### v2.3: sources registry (crt.sh + Cert Spotter + auto)

```text
  Available public CT sources
  Source       Endpoint                                  Notes                                                      
  -----------  ----------------------------------------  -----------------------------------------------------------
  auto         (crt.sh, then certspotter)                crt.sh with automatic fallback to Cert Spotter on failure
  certspotter  https://api.certspotter.com/v1/issuances  SSLMate Cert Spotter - unexpired only, ~10 req/hour keyless
  crt.sh       https://crt.sh/                           default - public JSON API (q, output=json) (default)
Sources are queried passively and sequentially; rate limits and terms of each service are respected.

===== EXCLUDE (rc=0) =====
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com

  example.com
  Name              W  Issuer         Valid from  Valid until  Certs  ID 
  ----------------  -  -------------  ----------  -----------  -----  ---
  example.com       -  Let's Encrypt  2024-01-01  2025-04-01   3      101
  *.example.com     *  Let's Encrypt  2025-01-01  2025-04-01   1      101
  api.example.com   -  Let's Encrypt  2025-02-01  2025-05-01   1      102
  app.example.com   -  Let's Encrypt  2025-01-01  2025-04-01   1      101
  mail.example.com  -  Let's Encrypt  2025-03-01  2025-06-01   1      106
  Source: crt.sh  |  Observed: 2026-12-01 14:01:16 UTC  |  * = wildcard

  Scan summary
  ----------------------------------------------
  Source       crt.sh
  Observed     2026-12-01 14:01:16 UTC
  Domains      1
  Names        5 (1 wildcard)
  example.com  5 names (1 wildcard)

===== AUTO (rc=0) =====
[*] Querying auto for: example.com
  trying crt.sh ...
  query pattern: %.example.com
[!] crt.sh failed for example.com: Network error while contacting the CT source: crt.sh is down. Check your internet connection, proxy/VPN settings, or firewall, then try again.
  trying certspotter ...
  certspotter query: example.com (page 1)

  example.com
  Name             W  Issuer                 Valid from  Valid until  Certs  ID 
  ---------------  -  ---------------------  ----------  -----------  -----  ---
  example.com      -  Let's Encrypt          2026-01-01  2026-04-01   1      501
  *.example.com    *  Let's Encrypt          2026-01-01  2026-04-01   1      501
  api.example.com  -  Google Trust Services  2026-02-01  2026-05-01   1      502
  app.example.com  -  Let's Encrypt          2026-01-01  2026-04-01   1      501
  Source: certspotter  |  Observed: 2026-12-01 14:01:16 UTC  |  * = wildcard

  Scan summary
  ----------------------------------------------
  Source       certspotter
  Observed     2026-12-01 14:01:16 UTC
  Domains      1
  Names        4 (1 wildcard)
  example.com  4 names (1 wildcard)

===== MAXCYCLES (rc=10) =====
[*] Watch mode: crt.sh, interval 60s, 1 domain(s), max 3 cycle(s). Press Ctrl+C to stop.
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] Baseline: example.com: 6 name(s). Watching for new listings ...
[*] Next check in 59s ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] example.com: 1 newly discovered name(s):

  example.com
  Name             W  Issuer         Valid from  Valid until  Certs  ID 
  ---------------  -  -------------  ----------  -----------  -----  ---
  cdn.example.com  -  Let's Encrypt  2025-07-01  2025-10-01   1      999
  Source: crt.sh  |  Observed: 2026-12-01 14:01:16 UTC  |  green = new
[*] Next check in 59s ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[*] example.com: no new names (7 tracked).
[+] Reached --max-cycles (3 cycle(s)); stopping.
[*] example.com: 7 unique name(s) tracked.

===== PRUNE-DRYRUN (rc=0) =====
[*] Dry run: would prune 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== PRUNE (rc=0) =====
[+] Pruned 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== HTML (head) =====
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ct_monitor export</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}
table{border-collapse:collapse;width:100%;font-size:.9rem;}
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;}
th{background:#f4f6f8;}
.meta{color:#555;font-size:.85rem;}
</style>
</head>
<body>
<h1>ct_monitor export</h1>
<p class="meta">Generated: 2026-12-01T14:01:16+00:00 &middot; Tool: ct-monitor/2.3.0</p>
<p class="meta">Note: CT records are public records and may be incomplete; they do not prove that a domain is currently live or controlled by the user.</p>
<h2>example.com (2 names; source: crt.sh)</h2>
<table><thead><tr>
<th>Name</th>
<th>Wildcard</th>
<th>Issuer</th>
<th>Valid from</th>
<th>Valid until</th>
<th>Certs</th>
<th>ID</th>
<th>Source</th>
<th>Observed</th>
</tr></thead><tbody>
<tr><td>example.com</td><td>-</td><td>C=US, O=Let&#x27;s Encrypt, CN=R11</td><td>2026-10-01</td><td>2027-01-01</td><td>2</td><td>424242</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
<tr><td>*.example.com</td><td>yes</td><td>-</td><td>-</td><td>-</td><td>1</td><td>-</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
</tbody></table>
...  (full self-contained page: tables + footer links)
```

### v2.3: `--source auto` fallback (crt.sh down → Cert Spotter answers)

```text
[*] Querying auto for: example.com
  trying crt.sh ...
  query pattern: %.example.com
[!] crt.sh failed for example.com: Network error while contacting the CT source: crt.sh is down. Check your internet connection, proxy/VPN settings, or firewall, then try again.
  trying certspotter ...
  certspotter query: example.com (page 1)

  example.com
  Name             W  Issuer                 Valid from  Valid until  Certs  ID 
  ---------------  -  ---------------------  ----------  -----------  -----  ---
  example.com      -  Let's Encrypt          2026-01-01  2026-04-01   1      501
  *.example.com    *  Let's Encrypt          2026-01-01  2026-04-01   1      501
  api.example.com  -  Google Trust Services  2026-02-01  2026-05-01   1      502
  app.example.com  -  Let's Encrypt          2026-01-01  2026-04-01   1      501
  Source: certspotter  |  Observed: 2026-12-01 14:01:16 UTC  |  * = wildcard

  Scan summary
  ----------------------------------------------
  Source       certspotter
  Observed     2026-12-01 14:01:16 UTC
  Domains      1
  Names        4 (1 wildcard)
  example.com  4 names (1 wildcard)

===== MAXCYCLES (rc=10) =====
[*] Watch mode: crt.sh, interval 60s, 1 domain(s), max 3 cycle(s). Press Ctrl+C to stop.
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] Baseline: example.com: 6 name(s). Watching for new listings ...
[*] Next check in 59s ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] example.com: 1 newly discovered name(s):

  example.com
  Name             W  Issuer         Valid from  Valid until  Certs  ID 
  ---------------  -  -------------  ----------  -----------  -----  ---
  cdn.example.com  -  Let's Encrypt  2025-07-01  2025-10-01   1      999
  Source: crt.sh  |  Observed: 2026-12-01 14:01:16 UTC  |  green = new
[*] Next check in 59s ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[*] example.com: no new names (7 tracked).
[+] Reached --max-cycles (3 cycle(s)); stopping.
[*] example.com: 7 unique name(s) tracked.

===== PRUNE-DRYRUN (rc=0) =====
[*] Dry run: would prune 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== PRUNE (rc=0) =====
[+] Pruned 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== HTML (head) =====
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ct_monitor export</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}
table{border-collapse:collapse;width:100%;font-size:.9rem;}
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;}
th{background:#f4f6f8;}
.meta{color:#555;font-size:.85rem;}
</style>
</head>
<body>
<h1>ct_monitor export</h1>
<p class="meta">Generated: 2026-12-01T14:01:16+00:00 &middot; Tool: ct-monitor/2.3.0</p>
<p class="meta">Note: CT records are public records and may be incomplete; they do not prove that a domain is currently live or controlled by the user.</p>
<h2>example.com (2 names; source: crt.sh)</h2>
<table><thead><tr>
<th>Name</th>
<th>Wildcard</th>
<th>Issuer</th>
<th>Valid from</th>
<th>Valid until</th>
<th>Certs</th>
<th>ID</th>
<th>Source</th>
<th>Observed</th>
</tr></thead><tbody>
<tr><td>example.com</td><td>-</td><td>C=US, O=Let&#x27;s Encrypt, CN=R11</td><td>2026-10-01</td><td>2027-01-01</td><td>2</td><td>424242</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
<tr><td>*.example.com</td><td>yes</td><td>-</td><td>-</td><td>-</td><td>1</td><td>-</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
</tbody></table>
...  (full self-contained page: tables + footer links)
```

### v2.3: `watch --max-cycles 3 --fail-on-new` (bounded CI run, exit 10)

```text
[*] Watch mode: crt.sh, interval 60s, 1 domain(s), max 3 cycle(s). Press Ctrl+C to stop.
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] Baseline: example.com: 6 name(s). Watching for new listings ...
[*] Next check in 59s ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[+] example.com: 1 newly discovered name(s):

  example.com
  Name             W  Issuer         Valid from  Valid until  Certs  ID 
  ---------------  -  -------------  ----------  -----------  -----  ---
  cdn.example.com  -  Let's Encrypt  2025-07-01  2025-10-01   1      999
  Source: crt.sh  |  Observed: 2026-12-01 14:01:16 UTC  |  green = new
[*] Next check in 59s ...
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
[*] example.com: no new names (7 tracked).
[+] Reached --max-cycles (3 cycle(s)); stopping.
[*] example.com: 7 unique name(s) tracked.

===== PRUNE-DRYRUN (rc=0) =====
[*] Dry run: would prune 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== PRUNE (rc=0) =====
[+] Pruned 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== HTML (head) =====
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ct_monitor export</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}
table{border-collapse:collapse;width:100%;font-size:.9rem;}
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;}
th{background:#f4f6f8;}
.meta{color:#555;font-size:.85rem;}
</style>
</head>
<body>
<h1>ct_monitor export</h1>
<p class="meta">Generated: 2026-12-01T14:01:16+00:00 &middot; Tool: ct-monitor/2.3.0</p>
<p class="meta">Note: CT records are public records and may be incomplete; they do not prove that a domain is currently live or controlled by the user.</p>
<h2>example.com (2 names; source: crt.sh)</h2>
<table><thead><tr>
<th>Name</th>
<th>Wildcard</th>
<th>Issuer</th>
<th>Valid from</th>
<th>Valid until</th>
<th>Certs</th>
<th>ID</th>
<th>Source</th>
<th>Observed</th>
</tr></thead><tbody>
<tr><td>example.com</td><td>-</td><td>C=US, O=Let&#x27;s Encrypt, CN=R11</td><td>2026-10-01</td><td>2027-01-01</td><td>2</td><td>424242</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
<tr><td>*.example.com</td><td>yes</td><td>-</td><td>-</td><td>-</td><td>1</td><td>-</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
</tbody></table>
...  (full self-contained page: tables + footer links)
```

### v2.3: `history --prune 30d --dry-run` then real prune

```text
[*] Dry run: would prune 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== PRUNE (rc=0) =====
[+] Pruned 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== HTML (head) =====
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ct_monitor export</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}
table{border-collapse:collapse;width:100%;font-size:.9rem;}
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;}
th{background:#f4f6f8;}
.meta{color:#555;font-size:.85rem;}
</style>
</head>
<body>
<h1>ct_monitor export</h1>
<p class="meta">Generated: 2026-12-01T14:01:16+00:00 &middot; Tool: ct-monitor/2.3.0</p>
<p class="meta">Note: CT records are public records and may be incomplete; they do not prove that a domain is currently live or controlled by the user.</p>
<h2>example.com (2 names; source: crt.sh)</h2>
<table><thead><tr>
<th>Name</th>
<th>Wildcard</th>
<th>Issuer</th>
<th>Valid from</th>
<th>Valid until</th>
<th>Certs</th>
<th>ID</th>
<th>Source</th>
<th>Observed</th>
</tr></thead><tbody>
<tr><td>example.com</td><td>-</td><td>C=US, O=Let&#x27;s Encrypt, CN=R11</td><td>2026-10-01</td><td>2027-01-01</td><td>2</td><td>424242</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
<tr><td>*.example.com</td><td>yes</td><td>-</td><td>-</td><td>-</td><td>1</td><td>-</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
</tbody></table>
...  (full self-contained page: tables + footer links)

[+] Pruned 1 observation(s) across 0 domain(s) not seen since 2026-11-01T14:01:16+00:00.

===== HTML (head) =====
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ct_monitor export</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}
table{border-collapse:collapse;width:100%;font-size:.9rem;}
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;}
th{background:#f4f6f8;}
.meta{color:#555;font-size:.85rem;}
</style>
</head>
<body>
<h1>ct_monitor export</h1>
<p class="meta">Generated: 2026-12-01T14:01:16+00:00 &middot; Tool: ct-monitor/2.3.0</p>
<p class="meta">Note: CT records are public records and may be incomplete; they do not prove that a domain is currently live or controlled by the user.</p>
<h2>example.com (2 names; source: crt.sh)</h2>
<table><thead><tr>
<th>Name</th>
<th>Wildcard</th>
<th>Issuer</th>
<th>Valid from</th>
<th>Valid until</th>
<th>Certs</th>
<th>ID</th>
<th>Source</th>
<th>Observed</th>
</tr></thead><tbody>
<tr><td>example.com</td><td>-</td><td>C=US, O=Let&#x27;s Encrypt, CN=R11</td><td>2026-10-01</td><td>2027-01-01</td><td>2</td><td>424242</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
<tr><td>*.example.com</td><td>yes</td><td>-</td><td>-</td><td>-</td><td>1</td><td>-</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
</tbody></table>
...  (full self-contained page: tables + footer links)
```

### v2.3: HTML report head (`-o report.html`)

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ct_monitor export</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;}h2{margin-top:1.6rem;font-size:1.1rem;}
table{border-collapse:collapse;width:100%;font-size:.9rem;}
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;}
th{background:#f4f6f8;}
.meta{color:#555;font-size:.85rem;}
</style>
</head>
<body>
<h1>ct_monitor export</h1>
<p class="meta">Generated: 2026-12-01T14:01:16+00:00 &middot; Tool: ct-monitor/2.3.0</p>
<p class="meta">Note: CT records are public records and may be incomplete; they do not prove that a domain is currently live or controlled by the user.</p>
<h2>example.com (2 names; source: crt.sh)</h2>
<table><thead><tr>
<th>Name</th>
<th>Wildcard</th>
<th>Issuer</th>
<th>Valid from</th>
<th>Valid until</th>
<th>Certs</th>
<th>ID</th>
<th>Source</th>
<th>Observed</th>
</tr></thead><tbody>
<tr><td>example.com</td><td>-</td><td>C=US, O=Let&#x27;s Encrypt, CN=R11</td><td>2026-10-01</td><td>2027-01-01</td><td>2</td><td>424242</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
<tr><td>*.example.com</td><td>yes</td><td>-</td><td>-</td><td>-</td><td>1</td><td>-</td><td>crt.sh</td><td>2026-12-01 10:00:00 UTC</td></tr>
</tbody></table>
...  (full self-contained page: tables + footer links)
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
