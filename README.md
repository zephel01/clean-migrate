# clean-migrate

Before you move a WordPress site to another server, check locally whether its contents are safe to carry over. [日本語の説明](README.ja.md) is the full document.

1. **Can the data be retrieved?** `scan/fetch.sh` pulls files over SSH and compares every hash with the source.
2. **Is it contaminated?** `scan` compares core, plugins and themes with official releases, and inspects uploads and the SQL dump.
3. **Are there signs of intrusion?** `logs` reads access logs and checks whether the files found by `scan` were actually requested, plus likely login break-ins and admin operations.

```bash
python3 tool/cleanmig.py scan ./backup/public_html --sql ./backup/db.sql.gz --out ./reports/scan
python3 tool/cleanmig.py logs ./backup/logs --scan ./reports/scan/report.json --out ./reports/logs
python3 tool/cleanmig.py summary --scan ./reports/scan/report.json --logs ./reports/logs/report.json --out ./reports
```

Reports of false positives are welcome. Paste only `share.txt` into an issue: it has counts and categories, without file names, URLs or IP addresses. Do not paste `report.md`.

The same tool can then rebuild from official sources and publish a static site (`export`, `gate`, `deploy`). That part is optional.

**"Nothing found" is not proof that a site is safe.** This is not a forensics tool.

| Command | Reads | Writes | Connects to |
|---|---|---|---|
| `scan` | the given folder and SQL dump | report in `--out` | api.wordpress.org, downloads.wordpress.org (version numbers and plugin/theme folder names only); nothing with `--offline` |
| `logs` | the given access logs and the `scan` report | report in `--out` | nothing |
| `summary` | both reports | one page in `--out` | nothing |
| `export` | pages of the given WordPress | an empty `--out` folder | the single `--origin` |
| `gate` | the folder to publish | report in `--out` | nothing |
| `deploy` | the folder to publish | release copy in `--work` | dry run: npm. `--apply`: Cloudflare or AWS |

It never executes scanned PHP, never follows symlinks, never modifies the source, and sends no telemetry. `scan` lists every URL it contacted in its report. One file, Python standard library only: [`tool/cleanmig.py`](tool/cleanmig.py).

`deploy` is a dry run until `--apply`, and refuses to publish while `gate` reports a HIGH finding.

**Known limits:** the strength of this tool is comparison with official releases, not recognizing malicious code. With harmless home-made markers, an earlier version flagged only 4/14; after the design was changed in response, it flags 14/14 when the surrounding code could be verified, but only 6/14 when the theme was a custom one. Real malware has not been tested. For custom themes it also writes a review sheet listing every call that is not on an allowlist of display functions; on markers it had never seen, 7/12 were listed. Paid or custom code is always reported as unverifiable: reinstall it from the original source instead of carrying it over, even if nothing is found.

Access logs are short-lived and can be erased, and a successful login is inferred from the response code, so "nothing found" there proves little.

**Status:** log analysis has been checked against logs from a real WordPress 7.2 on Apache and one million synthetic lines, not against logs from a shared host. Scanning, WordPress behind Access and Tunnel, static export, Cloudflare deployment, and the WAF custom rules and rate limit (Free plan) have been run on real systems with a test site. The managed WAF ruleset (Pro and above) and the AWS target have only been validated, not deployed.

License: MIT
