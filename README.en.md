<div align="center">

# clean-migrate

**Check whether a WordPress site is safe to carry over before you move it to another server**

[![test](https://github.com/zephel01/clean-migrate/actions/workflows/test.yml/badge.svg)](https://github.com/zephel01/clean-migrate/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-22d3ee)
![Telemetry](https://img.shields.io/badge/telemetry-none-lightgrey)

[日本語](README.md) | English

</div>

---

| Question | Use | What it looks at |
|---|---|---|
| 1. Can the data be retrieved? | `scan/fetch.sh` | Pulls the files over SSH and compares every hash with the source |
| 2. Is it contaminated? | `scan` | Compares core, plugins and themes with the official releases. Also looks for PHP in the uploads folder, code injected into the database, and plugins withdrawn from the official directory |
| 3. Are there signs of intrusion? | `logs` | Reads access logs: whether files found in step 2 were actually requested, likely login break-ins, and admin operations to verify |

> [!IMPORTANT]
> **"Nothing found" is not proof that a site is safe.** Whatever could not be checked is always listed as "not checked". This tool does not determine how an intruder got in or whether data leaked.

> [!NOTE]
> Command output, reports and the migration guide are currently in Japanese only. Severity levels (`HIGH` / `MEDIUM` / `INFO`), exit codes and the top-level keys in `report.json` are in English.

## Quick start

You only need Python 3.10 or later. Run it on a backup you have already downloaded. It never modifies the originals and never executes the PHP.

```bash
git clone https://github.com/zephel01/clean-migrate && cd clean-migrate

# Contamination (--sql is optional; without it the database is reported as not checked)
python3 tool/cleanmig.py scan ./backup/public_html --sql ./backup/db.sql.gz --out ./reports/scan

# Signs of intrusion (a folder of access logs; .gz is fine)
python3 tool/cleanmig.py logs ./backup/logs --scan ./reports/scan/report.json --out ./reports/logs

# One-page summary
python3 tool/cleanmig.py summary --scan ./reports/scan/report.json --logs ./reports/logs/report.json --out ./reports
```

If you suspect the backup is infected, do not examine it on your everyday machine. Use an [isolated environment](docs/migration-guide.ja.md) (guide in Japanese).

To have someone else review the results, run `check` (or `share` on existing reports). It writes `share/send.json` with the site name, email addresses, IP addresses, admin names and secrets masked, and sends nothing. Read `share/send-preview.md` before you hand it over, and never share passwords or the backup itself.

**Please report false positives and failures in an [issue](https://github.com/zephel01/clean-migrate/issues).** Pasting `share.txt` is enough: it has only counts and categories, with no file names, URLs or IP addresses. Do not paste `report.md`, which does contain them.

## Next step: republish without carrying over the contamination

If you work alone and only need your own PC and Cloudflare, follow [Getting started](docs/getting-started.ja.md) (in Japanese) from the top. It also covers switching DNS, where certificates are created, and what to do about email.

After checking, the same tool can take you further: reinstall core, themes and plugins from official sources, bring over only the inspected images and database, and publish the site as static files. This part is optional.

### Before and after

![Before: visitors, admins and attackers all reach WordPress on the same shared server directly. After: Cloudflare WAF and Access sit in front, visitors see only a static site, and WordPress runs in Docker with no public ports, reached through a Tunnel](docs/images/architecture.en.png)

| | Before | After | Provided by |
|---|---|---|---|
| What people read | WordPress builds each page on request | Finished static files only | `export` / `gate` / `deploy` |
| Entrance | Requests reach the server directly | Requests pass through Cloudflare WAF | [`infra/cloudflare/`](infra/cloudflare) |
| Admin screens | Anyone can reach the login page | Only people approved in Access can reach it | [`infra/cloudflare/`](infra/cloudflare) |
| WordPress and database | On the public server | In Docker with no public ports, connected through a Tunnel | [`cms/`](cms) |

After editing a post, export and deploy again to update the public site.

**We do not assume that every intrusion can be prevented.** Sooner or later, holes will be found in WordPress and its plugins. The design assumes something will be broken into:

- **Limit what can be reached**: no program runs on the public side, and only approved people can see the admin screens
- **A configuration mistake must not leave the door open**: if the Access settings are deleted by accident, the Tunnel still checks and refuses. Host names that Access cannot protect are rejected before anything is created
- **Be ready to rebuild**: a copy of every published release is kept, and WordPress is reinstalled from official sources

## What this tool does and does not do

| Command | Reads | Writes | Connects to |
|---|---|---|---|
| `scan` | The given folder and SQL dump (and your local ClamAV with `--clamav`) | In `--out`: the report, a plugin reinstall list and theme review sheets | api.wordpress.org and downloads.wordpress.org, sending only version numbers and plugin/theme folder names, to compare files and check for withdrawn plugins. Nothing with `--offline` |
| `logs` | The given access logs and the `scan` result | Report in `--out` | Nothing |
| `summary` | The `scan` and `logs` results | Summary in `--out` | Nothing |
| `dns` | Publicly visible DNS of the given domain (and, with `--zone-file`, a file exported from Cloudflare) | In `--out`: the report and a copy of the current DNS | cloudflare-dns.com, sending only the names to look up. With `--ct`, also crt.sh, sending the domain name |
| `cert` | Certificates of the given hosts and the response headers of their top page | Report in `--out` | Only the given hosts |
| `check` / `share` | Same as `scan` and `logs`; `share` reads only `report.json` | Only inside `--out` | Same as `scan`; `share` never connects |
| `carry` | The given folder and DB dump | Importable posts, selected media and a breakdown in `--out` | api.wordpress.org (plugin availability). None with `--offline` |
| `preview` | Same as `carry` | `--out`, plus a local Docker WordPress bound to 127.0.0.1 | Same as `carry`, plus Docker Hub and WordPress.org. Cloudflare only with `--apply` |
| `export` | Pages of the given WordPress | An empty `--out` folder | Only the single `--origin` |
| `gate` | The folder to publish | Report in `--out` | Nothing |
| `deploy` | The folder to publish | A copy of the release in `--work` | Dry run: npm, to get the cf CLI. `--apply`: Cloudflare or AWS |

- It does not execute the PHP it inspects and does not follow symbolic links.
- It does not modify or delete the originals, and stops if the output folder is inside them.
- Folder names of your own custom plugins and themes are also sent for comparison. Use `--offline` if you do not want those names to leave your machine.
- The `logs` report contains the IP addresses of suspicious clients and of clients that used the admin screens. It never includes the part of a URL after `?`.
- It sends no telemetry. The Cloudflare CLI called by `deploy` sends anonymous usage data by default, so it is run with that turned off (`DO_NOT_TRACK=1`). `scan` lists every URL it contacted in its report.
- It uses only the Python standard library, in one file: [`tool/cleanmig.py`](tool/cleanmig.py).

## In a hurry: from a copy to a temporary site in one command

Instead of asking you to judge what is suspicious, this carries over only what is on an allow list: posts, pages, categories, menus, approved comments, and media whose contents match their type. No PHP, settings, accounts or plugins are carried over.

```bash
python3 tool/cleanmig.py preview ./backup/public_html --sql ./backup/db.sql.gz \
  --name my-site --out ./work/preview
```

![Writing on your own PC. Visitors and attackers can reach only the static site on Cloudflare. WordPress runs in Docker on your PC and is managed from the browser on that PC, or from your own devices over Tailscale](docs/images/architecture-local.en.png)

You manage the site from the browser on the PC that runs WordPress (`http://localhost:8080/wp-admin/`), so Access, a Tunnel and an admin domain are not needed. To write from your phone, open the port to your own devices only with Tailscale (`tailscale serve`, never `funnel`; steps in [docs/away.ja.md](docs/away.ja.md), Japanese). After editing, run `export` and `deploy` again, and keep a copy of the database and images off that PC.

To go live on your own domain you also need DNS: first move DNS to Cloudflare with every record unchanged, then switch only the web records. Mail records stay as they are. `preview` itself never touches DNS.

It builds a new WordPress in local Docker, exports static files and runs the pre-publish checks. **Nothing leaves your machine until you add `--apply`.** A `workers.dev` address can be opened by anyone who knows it. Not suited to shops, membership or booking sites; custom themes are replaced by a default theme. This is not an intrusion check: keep the original copy and logs, and run `check` on them later.

## Usage

Publishing to Cloudflare also needs Node.js, and publishing to AWS also needs the AWS CLI.

The safer way to retrieve and inspect a site is the isolated set in `scan/` (a retrieval script and a container).

```bash
# 1. Scan (a local copy, not on the server)
python3 tool/cleanmig.py scan ./original/public_html --sql ./original/db.sql.gz --out ./reports/scan

# 2. Turn the rebuilt WordPress into static files
python3 tool/cleanmig.py export --origin http://127.0.0.1:8080 --host cms.example.com \
  --public https://www.example.com --out ./dist

# 3. Check before publishing
python3 tool/cleanmig.py gate ./dist --own-host www.example.com --forbid cms.example.com --out ./reports/gate

# 4. Publish. This is a dry run until you add --apply
python3 tool/cleanmig.py deploy ./dist --target cloudflare --name my-site \
  --domain www.example.com --forbid cms.example.com --work ./work \
  --account-id <your Cloudflare account ID>
```

`deploy` refuses to publish while `gate` reports a HIGH finding. Approve external scripts you recognize one at a time with `--allow-host`.

Exit codes of `scan` / `logs` / `dns` / `cert` / `gate`: 0 = nothing found, 1 = HIGH or MEDIUM findings, 2 = nothing found, but some items were not checked.

The full procedure is in the [migration guide](docs/migration-guide.ja.md) (Japanese). The [service inventory](docs/service-inventory.ja.md) (Japanese) lists Onamae.com and ConoHa services that are easy to miss, and the order for transferring a domain.

## Folders

| Path | Contents |
|---|---|
| `tool/` | `cleanmig.py` and its automated tests |
| `scan/` | Retrieval script and the isolated inspection container |
| `cms/` | WordPress for writing: `local.yaml` for your own PC only, `compose.yaml` for running behind Access |
| `infra/cloudflare/` | Terraform for the WAF, Access and Tunnel |
| `infra/aws/` | CloudFormation for a private S3 bucket and CloudFront |
| `docs/` | Getting started and the migration guide (Japanese) |

## What has been tested

| Part | Status |
|---|---|
| Scan, static export, pre-publish check | Tested in a simulated environment |
| Access log analysis | Tested on logs produced by a real WordPress 7.2 on Apache, and on one million synthetic lines. **Not tested on real logs from a shared hosting provider** |
| DNS check before switching (`dns`) | Tested by reading real domains and on made-up settings. **Not yet used for a real switch** |
| Certificate check (`cert`) | Tested on real sites and on public test sites with expired and otherwise bad certificates |
| Masking names and contacts (`share`) | Tested on made-up data. **Not yet tried on real sites** |
| WordPress on your own PC (`cms/local.yaml`) | Tested in Docker on Linux, from importing an old database to static export and the pre-publish check. Not tested on Mac or Windows |
| Inspection in the isolated container | Tested on a real machine (Ubuntu) |
| Publishing to Cloudflare, Access, WordPress behind Tunnel | Tested in a live environment |
| WAF custom rules and rate limit | Tested in a live environment (Free plan) |
| WAF managed ruleset (Pro and above), publishing to AWS | **Configuration validated only. Not tested live** |

## Known limits

- **The strength of this tool is comparison with official releases, not recognizing malicious code.** Results with harmless markers we made ourselves:

  | Condition | Found |
  |---|---|
  | Markers placed in core, uploads, or a theme that can be compared with the official release | 14 / 14 |
  | The same markers, with those in the theme moved to a custom theme that cannot be compared (automatic findings) | 6 / 14 |
  | Never-before-seen markers listed on the review sheet for a custom theme (when the allowlist approach was introduced) | 7 / 12 |

  Before the comparison was strengthened, an earlier version found 4 / 14 of these markers. The design was changed after seeing that result, so 14 / 14 is not a first-try score.
  The detection rate on real malware has not been measured.
- **Do not carry over code that could not be compared, even if nothing was found in it.** Paid and custom plugins and themes are always reported as unverifiable. Reinstall them from the developer's original. If you keep using a theme, a person must read every line of its review sheet, and even the sheet can miss things.
- Access log analysis has these limits:
  - Logs are kept only for a short time, and some servers keep none unless you turn them on. An intruder may also have erased them.
  - Logs do not contain what was submitted, so a successful login is inferred from the response code. Two-factor authentication and plugins that change the login screen can throw this off.
  - Repeated login failures are counted per client. Attacks spread across many IP addresses, or a single login with a stolen password, will not show up as repeated failures. Go through the list of clients that used the admin screens with the people who run the site.
  - If the log contains only the IP addresses of a CDN or proxy, per-client results are unreliable. The report says so when that happens.
  - It reads the formats commonly used by Apache and Nginx (common / combined, with or without a leading host name).
- Signs of ransomware (files that look encrypted, ransom notes) have been tested only with artificial files.
- The container in `scan/` has been tested on Ubuntu 26.04 with Docker, and nowhere else.
- On a clean WordPress 7.2 (Japanese) with 10 popular plugins and extra themes, more than 22,000 files, there were no HIGH or MEDIUM false positives.
- It does not detect attacks that exploit image files themselves.
- `dns` checks only publicly visible records. It cannot find records whose names it does not know, so compare with the list in your current DNS provider. It does not check email contents or forwarding settings.
- Search, comments, member features and shopping carts do not work on a static site. Forms need a separate endpoint.
- Only MySQL / MariaDB dumps are supported, and the whole dump is read into memory.

## License

MIT
