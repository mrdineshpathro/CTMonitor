# CT Monitor

![CT Monitor](logo.png)

**CT Monitor** is a passive Certificate Transparency (CT) monitor for the
terminal. It discovers certificate names associated with domains you supply by
reading **public CT records** (default source: [crt.sh](https://crt.sh/)).

It performs **no** DNS brute forcing, port scanning, crawling, exploitation, or
any other active reconnaissance — it only queries public certificate
transparency logs, sequentially and politely.

## Features

- **Commands:** `scan` (default), `watch`, `history`, `export`, `sources`
- **Multiple domains** on the command line or via `--domains-file FILE`
- Correct normalization/deduplication, newline-separated SAN parsing,
  wildcard handling, and genuine-subdomain matching
  (`example.com` matches `app.example.com`, never `notexample.com`)
- **Certificate details** per name: issuer, validity dates, certificate ID,
  plus the CT source and observation time
- **Optional local SQLite history** — watch mode reports only names newly
  observed after its initial baseline (even across restarts)
- **Exports:** TXT, JSON, CSV — never containing terminal color codes
- **Retries/backoff** with jitter, request timeouts, clear messages for
  network errors, malformed responses, HTTP 429, and clean Ctrl+C handling
- **Rich UI when available** (panels, tables, cyan headings, green new
  findings, amber wildcards/warnings, red errors) with a plain-text fallback
- `--no-color`, `NO_COLOR`, and automatic color-off when output is redirected

## Requirements

- Python **3.10+** (Kali's stock `python3` works; core is standard-library
  only — nothing to `pip install` for basic use)
- Optional, recommended: **Rich** for the polished interface

### Kali Linux setup

```bash
git clone https://github.com/mrdineshpathro/CTMonitor.git
cd CTMonitor
chmod +x ct_monitor.py

# Optional but recommended - the Rich UI:
sudo apt install -y python3-rich
# ...or with pip:
pip3 install --break-system-packages rich
```

## Usage

```bash
# Scan one domain once (classic form - 'scan' is the default command)
python3 ct_monitor.py example.com

# Explicit command, multiple domains, or a domains file
python3 ct_monitor.py scan example.com other.org
python3 ct_monitor.py scan --domains-file domains.txt

# Watch mode: first cycle = baseline, later cycles report ONLY new names
python3 ct_monitor.py watch example.com --interval 300
python3 ct_monitor.py example.com --watch --interval 300   # legacy form

# View local history / export stored results
python3 ct_monitor.py history
python3 ct_monitor.py history example.com
python3 ct_monitor.py export example.com -o names.json
python3 ct_monitor.py export -o all.csv --format csv

# Scan and export in one go (format inferred from the extension)
python3 ct_monitor.py scan example.com -o names.txt
python3 ct_monitor.py scan example.com -o names.json --format json

# List registered CT sources; disable colors; pick another history file
python3 ct_monitor.py sources
python3 ct_monitor.py scan example.com --no-color
python3 ct_monitor.py watch example.com --db ./my_history.db
python3 ct_monitor.py scan example.com --no-history   # no SQLite writes
```

`python3 ct_monitor.py --help` (and each subcommand's `--help`) documents all
options: `--timeout`, `--retries`, `--interval` (minimum 60 s), `--source`,
`--output/--format`, `--no-history`, `--db`.

## Local history (SQLite)

By default, scan and watch results are recorded in
`~/.local/share/ctmonitor/ctmonitor.db` (override with `--db PATH`, disable
with `--no-history`). The `history` command shows tracked domains and names
(first seen, last seen, observation count); the `export` command writes them
to TXT/JSON/CSV. In watch mode the stored baseline means a restarted watch
does not re-report names it has already seen.

## CT sources

`crt.sh` is the default and only source registered today. Sources are
pluggable: subclass `CTSource`, implement `fetch()`, and register it in the
`SOURCES` registry — see `python3 ct_monitor.py sources`. Public sources are
queried sequentially with pauses, exponential backoff on transient errors,
and a minimum watch interval; **rate limits and terms of service are
respected and never bypassed.**

## Testing

The test suite mocks all HTTP — it never contacts real services:

```bash
python3 -m unittest test_ct_monitor -v
```

51 tests cover domain/name validation, wildcard and lookalike filtering,
aggregation, crt.sh parsing, retry/429/malformed/network error paths, all
three export formats (ANSI-free), SQLite history merging, watch baseline vs.
new-name reporting, CLI validation, and Rich/plain UI behavior.

## Sample terminal output

Rich interface (shown with colors disabled so it survives copy-paste;
colors are on by default in a terminal):

```text
╭───────────────────────────── ct_monitor v2.0.0 ──────────────────────────────╮
│                             C T   M O N I T O R                              │
│                   Passive Certificate Transparency Monitor                   │
╰──────────────────────────────────────────────────────────────────────────────╯
[*] Querying crt.sh for: example.com
  query pattern: %.example.com
  query pattern: example.com
                                  example.com

  Name              W   Issuer          Valid from   Valid until   Certs   ID
 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  example.com       -   Let's Encrypt   2026-09-12   2027-01-30        2   101
  *.example.com     *   Let's Encrypt   2026-09-12   2026-12-11        1   101
  api.example.com   -   Let's Encrypt   2026-10-01   2026-12-30        1   102
  app.example.com   -   Let's Encrypt   2026-09-12   2026-12-11        1   101
  mail.example.com  -   Let's Encrypt   2026-08-15   2026-11-13        1   106
  www.example.com   -   Let's Encrypt   2026-08-15   2026-11-13        1   106

     Source: crt.sh  |  Observed: 2026-12-01 10:14:33 UTC  |  * = wildcard
╭─ Scan summary ───────────────────────────────────────────────────────────────╮
│ Source: crt.sh                                                               │
│ Observed: 2026-12-01 10:14:33 UTC                                            │
│ Domains: 1                                                                   │
│ Names: 6 (1 wildcard)                                                        │
│ example.com: 6 names (1 wildcard)                                            │
╰──────────────────────────────────────────────────────────────────────────────╯
Note: CT records are public records and may be incomplete; they do not prove
that a domain is currently live or controlled by the user.
╭─ notes & links ──────────────────────────────────────────────────────────────╮
│ Note: CT records are public records and may be incomplete; they do not prove │
│ that a domain is currently live or controlled by the user.                   │
│                                                                              │
│ GitHub: https://github.com/mrdineshpathro                                    │
│ Instagram: https://www.instagram.com/mr_dineshpatro                          │
│ Buy me a coffee: https://buymeacoffee.com/mrdineshpathro                     │
╰──────────────────────────────────────────────────────────────────────────────╯
```

Without Rich (or with `--no-color`) the same information is printed as clean
aligned plain text.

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
