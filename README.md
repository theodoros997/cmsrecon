# cmsrecon

WordPress reconnaissance for authorized security assessments, with basic support for [Kentico](#kentico-sites). On WordPress, cmsrecon finds the WordPress version, the theme, the plugins, the JavaScript libraries, the users and the files a site should not expose, then matches everything against offline vulnerability data, with links to public exploits. It runs the same kind of checks as WPScan, without a paid API.

cmsrecon is reconnaissance only: it never guesses passwords, never submits a login form and never exploits anything. **Only scan sites you are authorized to test.**

```
$ cmsrecon -u https://example.com -o report.html
[+] Found: WordPress 6.4.2, 3 plugins, 2 themes, 4 JavaScript libraries, 3 users, 9 interesting findings
[!] Vulnerabilities: 2 confirmed, 1 likely

Summary
[!] CRITICAL plugin contact-form-7 5.3.1: Contact Form 7 <= 5.3.1 - Unrestricted File Upload (confirmed, no account needed, CVE-2020-35489, public exploit)
[!] CRITICAL wp-config.php backup exposed - https://example.com/wp-config.php.bak
[!] HIGH     Debug log exposed - https://example.com/wp-content/debug.log
[i] MEDIUM   PHP 7.4 is end of life - https://example.com/

Report written to report.html
```

## Contents

- [Why cmsrecon](#why-cmsrecon)
- [Install](#install)
- [Quick start](#quick-start)
- [Choosing a scan](#choosing-a-scan)
- [Common tasks](#common-tasks)
- [Kentico sites](#kentico-sites)
- [Reading the report](#reading-the-report)
- [Reports and output](#reports-and-output)
- [Configuration](#configuration)
- [What it checks](#what-it-checks)
- [Vulnerability data](#vulnerability-data)
- [What leaves your machine](#what-leaves-your-machine)
- [Exit codes](#exit-codes)
- [Documentation](#documentation)
- [Roadmap](#roadmap)

## Why cmsrecon

WPScan's checks are free, but its vulnerability data comes from an API with a small free daily quota; without a token it finds plugins but reports no vulnerabilities. cmsrecon:

- **Matches vulnerabilities offline** against free data (Wordfence Intelligence, the CVE List, retire.js), with no quota.
- **Shows its evidence.** Every plugin says how it was found and where its version came from, with a URL you can open to check it.
- **Separates facts from guesses.** Each vulnerability is *confirmed*, *likely* or *possible*, and a weakly detected version says so.
- **Says what an attack needs:** no account, or an account of which role, and whether anyone can register for it on that site.
- **Stays quiet by default.** It reads what the site shows before it guesses anything, paces itself, and slows down by itself when a site starts refusing requests, so a firewall ban costs the least.
- **Links public exploits** (Metasploit, Exploit-DB, Nuclei, GitHub) without ever downloading or running them.

## Install

Requires Go 1.26 or later.

```bash
git clone https://github.com/theodoros997/cmsrecon.git
cd cmsrecon
go build -o cmsrecon ./cmd/cmsrecon        # Windows: go build -o cmsrecon.exe ./cmd/cmsrecon
```

## Quick start

1. **Download the vulnerability data.** A free Wordfence Intelligence key gives the best data; without one, cmsrecon uses the CVE List.

   ```bash
   export WORDFENCE_API_KEY=...     # PowerShell: $env:WORDFENCE_API_KEY = "..."
   cmsrecon update
   ```

   Run it again whenever you want fresh data (a scan warns when the data is more than 7 days old), or add `--update` to a scan.

2. **Scan.**

   ```bash
   cmsrecon -u https://example.com
   ```

3. **Save a report** to read later or send. The format follows the file's extension:

   ```bash
   cmsrecon -u https://example.com -o report.html     # or report.json, report.md
   ```

Without `cmsrecon update`, a scan still finds the version, the plugins, the themes and the libraries, but checks no vulnerabilities and says so.

## Choosing a scan

| Scan | Command | Requests | What it is for |
|---|---|---|---|
| Quiet look | `--stealthy` | about 5 | Only the pages a visitor's browser loads, with a browser User-Agent: the version, the theme and the plugins the pages show, with their vulnerabilities |
| Standard | no option | about 120, plus 4 per plugin and theme found | Everything the site shows, each uncertain version checked further, the likeliest leftover files (backups, exports, `.git`, `.env`), users |
| Aggressive | `--aggressive` | thousands | Everything: brute force of the plugins and themes with known vulnerabilities, the full lists of file names, every way to read a version, TimThumb, media, more users and pages |

`--dry-run` prints the plan and the request estimate before anything is sent.

**How the standard scan stays quiet:**

- **What the site shows comes first, the guesses last.** Firewalls usually ban a scanner after many guesses answered 404; by then the version, the theme, the plugins and the users are already found, so a blocked scan keeps them.
- **It stops asking once it knows.** The ways to read a version are tried from the cheapest to the dearest, and the scan stops at the first that settles it.
- **It paces itself.** At most 10 requests per second (`--rate`). At the first rate limit, overload or timeout it sends one request at a time, further apart, then speeds up again. After several bad answers in a row it pauses, twice, before giving up (exit code 6).
- **It tries the likeliest names only:** 14 copies of `wp-config.php` instead of 38, for example.

The report's last line counts the requests answered "not found": the part of a scan the site's logs show as probing.

**About `--aggressive`:** it will be noticed, it can get your address blocked, and on a small host it can slow the site down. Use it with the owner's agreement, and add `--rate 5` or `--throttle 500` to be gentler. It is a preset, so options you give with it win (`--aggressive -e vp,u` keeps your list). It is not `--detection-mode aggressive`, which keeps WPScan's meaning (skip the passive checks).

## Common tasks

```bash
# Through Burp or another proxy, with how each finding was detected
cmsrecon -u https://example.com -v --proxy http://127.0.0.1:8080

# The default checks plus TimThumb scripts and uploaded files (+ adds to the default list)
cmsrecon -u https://example.com -e +tt,+m

# Also brute-force the folders of plugins and themes with known vulnerabilities
cmsrecon -u https://example.com --plugins-detection mixed --themes-detection mixed

# Check a few plugins you suspect, and no others
cmsrecon -u https://example.com --plugins-list akismet,elementor

# The exact plugin and theme list, with an administrator's Application Password
cmsrecon -u https://example.com --wp-auth admin:"abcd efgh ijkl mnop qrst uvwx"

# The origin server behind a CDN, or a site not in DNS yet
cmsrecon -u https://example.com --resolve 203.0.113.10
cmsrecon -u https://203.0.113.10/ --vhost www.example.com

# Slow and gentle: one request every 1.5 seconds
cmsrecon -u https://example.com --throttle 1500

# Stop after 15 minutes and report what was found
cmsrecon -u https://example.com --max-scan-duration 15m

# Keep an audit trail of every request sent
cmsrecon -u https://example.com --log-requests requests.tsv

# Render a saved scan again in another format
cmsrecon report report.json -o report.md

# Every option
cmsrecon scan -h
cmsrecon update -h
```

**Enumeration (`-e`)** takes WPScan's choices: `vp`/`p`/`ap` (vulnerable, popular or all plugins), `vt`/`t`/`at` (themes), `cb` (config backups), `dbe` (database exports), `bf` (backup folders), `tt` (TimThumb), `u[RANGE]` (users, default `u1-10`) and `m[RANGE]` (uploaded files, default `m1-100`). The default is `vp,vt,cb,dbe,bf,u`. A list replaces it; items starting with `+` add to it. The plugin and theme lists only matter with brute force (`--plugins-detection mixed`): by default, plugins are found from what the site shows.

**WPScan users:** `--url`, `--max-threads`, `--request-timeout`, `--disable-tls-checks`, `--rua`, `--cookie-string`, `--headers`, `--stealthy`, `--plugins-detection` and `--detection-mode` work as in WPScan, and `--throttle 500` and `--timeout 30` take WPScan's units (milliseconds, seconds). Options cmsrecon deliberately lacks, such as `--passwords`, give an error that says why.

## Kentico sites

cmsrecon recognizes Kentico (Kentico CMS, Kentico Xperience and Xperience by Kentico) by itself and runs a smaller scan, with the same command:

- **The product and its support status.** Support for Xperience 13 ends on 2026-12-31; earlier releases are not supported any more. This is reported even when the exact version is unknown, if the site has pages that only Xperience 13 and earlier have. A site built with the Portal Engine is reported as Kentico 12 or earlier, with the parts of the pages that show it.
- **Exposed pages:** the administration login, the installer and the staging service endpoint. They are only opened: cmsrecon does not test the staging service's authentication bypasses, and says which Nuclei templates do. The report lists what each one gave, so a blocked page is not mistaken for a missing one.
- **JavaScript libraries** with known vulnerabilities, and the response headers.
- **Configuration:** error pages with internal details, cookie flags, missing security headers and integrity checks (SRI), old TLS versions and weak ciphers, and the firewall in front. Other services of the host, such as a VPN, are out of scope.
- **Vulnerabilities** from the CVE List, with their public exploits. Data downloaded before cmsrecon knew Kentico has none: run `cmsrecon update` once.

Most Kentico sites do not show their version (only a generator tag, mostly on free licences, does). Their vulnerabilities are then *possible*: counted, and listed with `--possible`. Ask the site's owner for the version, or look at it in the administration; the report groups them by the newest release affected, so you can skip those of older releases. The CVE List and the researchers' write-up disagree on the hotfixes that fixed CVE-2025-2746 and CVE-2025-2747; treat anything before 13.0.178 as affected by one of them.

The administration of Xperience 13 often runs on another host than the site: scan both. Kentico has no public catalogue of plugins, so `-e` and the plugin, theme and user options do nothing on a Kentico site, and the estimate of `--dry-run` is for a WordPress one.

## Reading the report

While a scan runs, a status line on stderr shows each step as it finishes (`--no-progress` turns it off). The report then lists the interesting findings, the WordPress version, the themes, the plugins, the libraries and the users, and ends with a **Summary** of what matters most.

### Verdicts

| Verdict | Meaning |
|---|---|
| **confirmed** | The detected version is in the affected range, and the version is certain |
| **likely** | The version is in the range but less certain, or the sources disagree. Always comes with a note saying why, e.g. "The version (1.3.9) was detected with 40% confidence only: check it before relying on this" |
| **possible** | The version is unknown, or only a secondary source puts it in the range. Summed up in one line per plugin; `--possible` lists them |

Exit code 5 means confirmed or likely vulnerabilities were found.

### What an attack needs

```
|   [HIGH] TheGem Theme Elements <= 5.11.1 - Authenticated (Contributor+) Local File Inclusion
|     likely - CVE-2026-57804 - CVSS 7.5 - no fix available
|     Access: needs a Contributor account or higher
```

- **No account needed:** anyone on the internet can try it.
- **Needs a Subscriber account:** nearly the same when the site lets anyone register; the report says so when it found registration open.
- **Needs a Contributor account or more:** the attacker must have been given an account, or have stolen one. On a site with a few trusted authors, a much smaller risk.
- **A user must be tricked into opening a link:** CSRF and reflected XSS.

This is read from the advisory's title and CVSS vector; cmsrecon never creates an account or tries a login. Within a severity, the summary lists what anyone can reach first.

### Where a version came from

```
[!] goodlayers-core (confidence 99%)
    | Found by: https://example.com/wp-content/plugins/goodlayers-core/plugins/style.css?ver=1.3.9, referenced by https://example.com/
    | Version: 1.3.9 (confidence 40%)
    | Version from: ?ver= on the plugin's assets: https://…/style.css?ver=1.3.9 (weak: plugins and themes do not always set ?ver= to their version; check it)
```

The plugin's folder (`/wp-content/plugins/goodlayers-core/`) is not a page: most servers answer 404 or 403 for it, which is normal. `-v` shows it and every signal.

The surest sources of a plugin's version, strongest first:

1. `--wp-auth`: the exact list, from the site itself.
2. **File hashes** against WordPress.org's checksums of each release (95%): the files are those of that release, whatever any text says.
3. The readme's stable tag, or a tag the plugin prints itself, such as Elementor's meta generator (80%).
4. The version a plugin passes to its own script (60%).
5. Its changelog, a banner at the top of one of its files, its translation template (50-60%).
6. `?ver=` on its files (40-60%), the weakest. `?ver=` is whatever number the plugin passed when it loaded the file: a plugin that passes none gets the WordPress version, and a file of an integration with another plugin (`thegem-elements-elementor/inc/elementor/…`) carries that plugin's version. cmsrecon leaves both out.

A banner that names another product is a file the plugin copied, not its version. TheGem Elements ships a stylesheet that starts with `/*! elementor - v3.18.0 - 20-12-2023 */`; the report shows it as "Bundles a file from elementor 3.18.0", and what it does tell: that copy of the plugin was released on or after that date.

### Public exploits

After `cmsrecon update`, each vulnerability lists the public exploits for its CVEs, most trustworthy first: Metasploit modules (with the module to `use`), Exploit-DB entries (marked when verified), Nuclei templates, Packet Storm links and up to five GitHub repositories:

```
|   [CRITICAL] WordPress File Manager 6.0-6.8 - Unauthenticated Remote Code Execution
|     confirmed - CVE-2020-25213 - CVSS 9.8 - fixed in 6.9
|     Access: no account needed
|     Public exploits: 1 Metasploit module, 2 Exploit-DB entries (1 verified), 1 Nuclei template, 5 GitHub repositories (unreviewed)
|       Metasploit: exploit/multi/http/wp_file_manager_rce - https://github.com/rapid7/metasploit-framework/…
```

Exploit-DB entries that name a plugin and a matching version but no CVE are shown apart, as "Exploits that name this plugin but no CVE", since a name match is weaker. These are links only: cmsrecon never downloads or runs exploit code. GitHub repositories are unreviewed and some fake proofs of concept carry malware, so read any code before running it, and only against systems you are authorized to test.

## Reports and output

| Format | How | For |
|---|---|---|
| `cli` | the default, on stdout | reading in a terminal |
| `json` | `-o report.json` or `-f json` | tools and scripts; documented in [docs/json-report.md](docs/json-report.md) |
| `html` | `-o report.html` | one self-contained page with no script, which prints cleanly |
| `md` | `-o report.md` | a ticket or a wiki |

When the report goes to a file, a short summary is printed on stderr. Everything the target controls (titles, names, URLs) is escaped in the HTML and Markdown reports, and the values of exposed secrets (passwords in a `wp-config.php` copy, an `.env` file) are never written anywhere: only which settings were exposed.

`cmsrecon report scan.json -o scan.html` renders a saved JSON report again, without scanning. The HTML and Markdown reports say how each finding was found; in the terminal, `-v` does. `--log-requests FILE` writes every request (time, method, status, size, duration, URL, error) to a tab-separated file.

## Configuration

Options you always use go in a config file, one `option = value` per line, with the long option names:

```
# cmsrecon defaults
wordfence-key = 0123456789abcdef
proxy = http://127.0.0.1:8080
rate = 5
user-agent = Mozilla/5.0 (assessment by example.org)
```

cmsrecon reads it from `--config FILE`, else `$CMSRECON_CONFIG`, else `<user config dir>/cmsrecon/config` (`%AppData%\cmsrecon\config` on Windows, `~/.config/cmsrecon/config` on Linux, `~/Library/Application Support/cmsrecon/config` on macOS). The command line overrides it, and `--config none` skips it. `cmsrecon scan` and `cmsrecon update` each take the options they know from the same file; an unknown option is an error, so a typo does not go unnoticed.

The vulnerability data lives in `--data-dir` (default `<user cache dir>/cmsrecon`: `%LocalAppData%\cmsrecon` on Windows, `~/.cache/cmsrecon` on Linux).

**Network.** The default User-Agent is `cmsrecon/<version>`, so the scan is easy to find in the target's logs; `--user-agent` or `--random-user-agent` changes it. Only an explicit `--proxy` is used for the target (`http`, `https`, `socks5`); `HTTP_PROXY` and similar variables are ignored. `--http-auth`, `--cookie`, `-H` and `--insecure` work as in curl.

## What it checks

- **Pre-flight:** reachability, redirects, WordPress and [Kentico](#kentico-sites) detection, unfinished installs, firewall block pages. Connection failures are explained (DNS, refused, TLS certificate, timeout).
- **Interesting findings:** response headers, missing security headers, end-of-life PHP, PHP errors shown to visitors, XML-RPC, `readme.html`, `robots.txt`, open registration, multisite, directory listings, debug and PHP error logs, exposed `.git` and `.env`, `phpinfo()`, the database repair page, and the leftovers of tools and migrations; more with `--aggressive`.
- **Exposed backups:** `wp-config.php` copies, database exports and backup plugin folders.
- **WordPress version:** feeds, meta tags, core asset versions, the emoji settings, `readme.html`, `wp-links-opml.php`, the install page and the hashes of core files against WordPress.org's checksums of every release since 3.0.
- **Themes and plugins:** found from a small crawl of the site, its sitemaps, its REST API, 160 passive signatures and directory listings, with optional brute force; versions from readmes, changelogs, script data, file banners, translation templates and WordPress.org's checksums. Each says when WordPress.org last saw an update, and whether its folder lists files or exposes an error log.
- **JavaScript libraries:** jQuery, Bootstrap, Lodash, Moment and 60 more, each copy reported apart, so a plugin's old copy is not hidden behind WordPress's own.
- **Users:** REST API, oEmbed, feeds, sitemaps, posts and author IDs. Never through login error messages.
- **TimThumb** (`-e tt`) and **media** (`-e m`): the vulnerable image script old themes bundled; uploaded files, documents first.
- **Authenticated inventory** (`--wp-auth`): the exact plugin and theme list from the REST API.
- **Vulnerabilities** of all the above, with a verdict, what the attack needs and public exploits.

[docs/checks.md](docs/checks.md) lists every check, the request it makes, its confidence and the WPScan finder it corresponds to, and compares cmsrecon with WPScan feature by feature.

## Vulnerability data

| Source | Needs | Used for |
|---|---|---|
| [Wordfence Intelligence](https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/) | A free API key (`WORDFENCE_API_KEY` or `--wordfence-key`) | The primary vulnerability data |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Nothing | A cross-check, the only source without a Wordfence key, and the one for Kentico |
| [WordPress.org API](https://codex.wordpress.org/WordPress.org_API) | Nothing | Latest versions, popular slugs, every slug for `-e ap`/`at`, core checksums |
| [retire.js](https://github.com/RetireJS/retire.js) | Nothing | Vulnerable JavaScript libraries |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb), [Metasploit](https://github.com/rapid7/metasploit-framework), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Nothing | Public exploits by CVE |

Without a Wordfence key, expect fewer matches: CVE records name the affected plugin less reliably. Data from each source remains subject to its provider's terms.

**Disk and bandwidth.** The data directory holds 10 to 25 MB. The first full update downloads about 600 MB, most of it the CVE List, and needs about 1 GB free while it is read; later updates only fetch what changed. With a Wordfence key, you can skip the CVE List (unless you scan Kentico sites): `cmsrecon update --sources wordfence,wporg,retirejs,exploits,corehashes`. Deleting the data directory is safe.

## What leaves your machine

- **To the target:** the scan's requests, nothing else. They only read: GET and HEAD, plus one read-only XML-RPC `system.listMethods` call.
- **To WordPress.org, during a scan:** the name of a plugin whose version stays uncertain, to get the checksums of its releases. Nothing about the target. Answers are cached, so each is asked once. `--offline` turns this off.
- **During `cmsrecon update`:** downloads from the sources above, and your Wordfence key to Wordfence.

## Exit codes

| Code | `cmsrecon scan` |
|---|---|
| 0 | The scan completed |
| 1 | cmsrecon failed, e.g. the report could not be written |
| 2 | Invalid command line |
| 3 | A pre-flight check stopped the scan (unreachable, authentication required, 403, out-of-scope redirect, neither WordPress nor Kentico, WordPress.com, unfinished install); the report says why |
| 4 | `--max-scan-duration` was reached; the partial report is written |
| 5 | The scan completed and found confirmed or likely vulnerabilities, as WPScan's exit code 5 |
| 6 | The target kept failing or refusing requests, even after slowing down and pausing; the partial report is written |
| 130 | Interrupted with Ctrl-C; the partial report is written |

`cmsrecon update` exits with 0 when every source was updated or skipped, 1 when one failed (the others are still updated), 2 for an invalid command line and 130 when interrupted. `cmsrecon report` exits with 0, 1 when the file is not a cmsrecon JSON report or cannot be written, and 2 for an invalid command line.

## Documentation

- [docs/checks.md](docs/checks.md): every check, its request, its confidence, the scan order and pacing, and the comparison with WPScan.
- [docs/json-report.md](docs/json-report.md): the JSON report format.
- `cmsrecon scan -h`, `cmsrecon update -h`, `cmsrecon report -h`: every option.

## Roadmap

**v1** (done): discovery-first plugin and theme detection, core, plugin and theme versions with evidence, interesting findings and exposed backups, users, JavaScript libraries, TimThumb and media, offline vulnerability matching with verdicts and required access, public exploit links, CLI, JSON, HTML and Markdown reports, a config file, WPScan option names, quiet-first scan order with adaptive pacing, `--aggressive`, and basic Kentico support.

**v1.1:** theme versions from file hashes, detection of plugins closed on WordPress.org, SARIF reports.

## Not affiliated with WPScan

cmsrecon is an independent, clean-room project. It is not affiliated with WPScan or Automattic, and it uses no WPScan code or data files.

## License

[MIT](LICENSE)
