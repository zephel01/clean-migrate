# clean-migrate

Move a WordPress site without copying the old server wholesale: reinstall core, themes and plugins from official sources, carry over only inspected media and database content, and publish a static site. [日本語の説明](README.ja.md) is the full document.

**"Nothing found" is not proof that a site is safe.** This is not a forensics tool.

| Command | Reads | Writes | Connects to |
|---|---|---|---|
| `scan` | the given folder and SQL dump | report in `--out` | api.wordpress.org, downloads.wordpress.org (version numbers and plugin/theme folder names only); nothing with `--offline` |
| `export` | pages of the given WordPress | an empty `--out` folder | the single `--origin` |
| `gate` | the folder to publish | report in `--out` | nothing |
| `deploy` | the folder to publish | release copy in `--work` | dry run: npm. `--apply`: Cloudflare or AWS |

It never executes scanned PHP, never follows symlinks, never modifies the source, and sends no telemetry. `scan` lists every URL it contacted in its report. One file, Python standard library only: [`tool/cleanmig.py`](tool/cleanmig.py).

`deploy` is a dry run until `--apply`, and refuses to publish while `gate` reports a HIGH finding.

**Known limits:** the strength of this tool is comparison with official releases, not recognizing malicious code. With harmless home-made markers, an earlier version flagged only 4/14; after the design was changed in response, it flags 14/14 when the surrounding code could be verified, but only 6/14 when the theme was a custom one. Real malware has not been tested. For custom themes it also writes a review sheet listing every call that is not on an allowlist of display functions; on markers it had never seen, 7/12 were listed. Paid or custom code is always reported as unverifiable: reinstall it from the original source instead of carrying it over, even if nothing is found.

**Status:** scanning, WordPress behind Access and Tunnel, static export, Cloudflare deployment, and the WAF custom rules and rate limit (Free plan) have been run on real systems with a test site. The managed WAF ruleset (Pro and above) and the AWS target have only been validated, not deployed.

License: MIT
