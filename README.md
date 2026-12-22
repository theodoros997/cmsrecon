# cmsrecon

WordPress reconnaissance for authorized security assessments, with basic support for [Kentico](#kentico-sites). On WordPress, cmsrecon runs the same kind of checks as WPScan, with vulnerability matching that needs no paid API subscription.

> **Status: v1 feature-complete, not yet released.** `cmsrecon scan` runs the pre-flight checks, the interesting findings, core version detection, theme, plugin, JavaScript library and user enumeration, the backup searches, and matches everything it finds against offline vulnerability data that `cmsrecon update` downloads. See the [roadmap](#roadmap).

## Why

WPScan's checks are free, but its vulnerability data comes from an API with a small free daily quota. Without a token, it finds plugins but reports no vulnerabilities. cmsrecon:

- **Matches vulnerabilities offline** against free data (Wordfence Intelligence and the CVE List). There is no per-request quota, and a scan only contacts the target.
- **Shows its evidence for every version** it detects: which signals agreed and how confident it is.
- **Separates confirmed vulnerabilities from guesses.** When a version is unknown, cmsrecon says so instead of listing every vulnerability the plugin has ever had.

cmsrecon is reconnaissance only. It never guesses passwords, submits login forms or exploits anything. **Only scan sites you are authorized to test.**

## Build

Requires Go 1.26 or later.

```bash
git clone https://github.com/theodoros997/cmsrecon.git
cd cmsrecon
go build -o cmsrecon ./cmd/cmsrecon        # Windows: go build -o cmsrecon.exe ./cmd/cmsrecon
```

## Usage

Download the vulnerability data first, and again whenever you want fresh data:

```bash
export WORDFENCE_API_KEY=...   # free, from your Wordfence account; optional
cmsrecon update
```

In PowerShell, set the key with `$env:WORDFENCE_API_KEY = "..."`, or put it in the [config file](#config-file).

Then scan:

```bash
cmsrecon -u https://example.com
cmsrecon scan https://example.com -v --proxy http://127.0.0.1:8080
cmsrecon scan https://example.com --detection-mode passive -o report.json   # the format follows the extension
cmsrecon scan https://example.com -o report.html                      # one self-contained page, printable
cmsrecon -u https://example.com --plugins-detection mixed -e vp,vt   # also brute-force plugin folders
cmsrecon -u https://example.com --plugins-list akismet,elementor      # also check these plugins, and no others
cmsrecon -u https://example.com --stealthy                            # browser User-Agent, passive detection
cmsrecon -u https://example.com --aggressive                          # every check and the full lists
cmsrecon -u https://example.com --possible                            # list every possible vulnerability
cmsrecon -u https://example.com -e +tt,+m                             # the default list, plus TimThumbs and uploaded files
cmsrecon -u https://10.0.0.5/ --vhost www.example.com                 # scan www.example.com on that server
cmsrecon -u https://example.com --update                              # refresh the data first
cmsrecon -u https://example.com --max-scan-duration 15m               # stop after 15 minutes, report what was found
cmsrecon -u https://example.com --dry-run                             # the plan and about how many requests
cmsrecon report report.json -o report.md                              # render a saved report again
cmsrecon scan -h
cmsrecon update -h
```

### Choosing a scan

| Scan | Command | Requests | What it is for |
|---|---|---|---|
| Quiet look | `--stealthy` | about 5 | Only the pages a visitor's browser loads: the version, the theme and the plugins the pages show, with their vulnerabilities |
| Standard | no option | about 120, plus 4 per plugin and theme found | Everything a site shows, each version checked where it is uncertain, the likeliest leftovers (backups, exports, `.git`, `.env`), users |
| Aggressive | `--aggressive` | thousands | Everything: brute force of the plugins and themes with known vulnerabilities, the full lists of names, every way to read a version, TimThumb, media, more users and pages |

The standard scan is built to find the most with the fewest requests:

- **What the site shows comes first, the guesses last.** A firewall that bans a scanner does it after the guesses that answer 404; by then the version, the theme, the plugins and the users are already found, so a scan that gets blocked keeps them.
- **It stops asking once it knows.** The ways to read a version are tried from the cheapest to the dearest, and the scan stops at the first that settles it. A site that shows its WordPress version in its feed costs one request for it.
- **It paces itself.** At most 10 requests per second (`--rate`), and at the first rate limit, overload or timeout it sends one request at a time, further apart, then speeds up again. After several bad answers in a row it pauses, twice, before giving up (exit code 6).
- **It tries the likeliest names only** (14 copies of `wp-config.php` instead of 38, for example); `--aggressive` tries them all.

The report's last line says how many requests answered "not found": that is the part of a scan a site's logs show as probing. `--dry-run` shows the plan and the estimate before anything is sent.

`--aggressive` trades all of that for coverage. It will be noticed, it can get your address blocked, and on a small host it can slow the site down: use it with the owner's agreement, and add `--rate 5` or `--throttle 500` to be gentler. It is a preset, so an option you give with it wins (`--aggressive -e vp,u` keeps your list). It is not `--detection-mode aggressive`, which keeps WPScan's meaning: only the passive checks are skipped.

`-e` replaces the default list (`vp,vt,cb,dbe,bf,u`); items that start with `+` add to it instead. WPScan's option names work too (`--url`, `--max-threads`, `--request-timeout`, `--disable-tls-checks`, `--rua`, `--cookie-string`, `--headers`), and `--throttle 500` and `--timeout 30` take WPScan's units (milliseconds and seconds).

Without `cmsrecon update`, a scan still detects plugins, themes, libraries and versions with the lists built into cmsrecon, but matches no vulnerabilities and says so.

`cmsrecon update` stores its data in `--data-dir` (default: `<user cache dir>/cmsrecon`, which is `C:\Users\<you>\AppData\Local\cmsrecon` on Windows and `~/.cache/cmsrecon` on Linux). Each source is replaced atomically and independently, so a source that fails keeps its previous data. The downloads use the `HTTPS_PROXY` environment variable or `--proxy`. [Disk space and downloads](#disk-space-and-downloads) says how much each source takes.

While a scan or an update runs, a status line on stderr shows what it is doing, how long it has been running and how many requests it sent, and each step that finishes leaves a line with its result:

```
Scanning https://example.com/
[+] Loading data: Wordfence, CVE List, WordPress.org, retire.js, public exploits, core checksums (310ms)
[+] Pre-flight: WordPress at https://example.com/ (nginx) (420ms)
[+] WordPress version: 6.4.2 (confidence 100%) (1.9s)
[+] Main theme: astra 4.6.1 (240ms)
[+] Interesting findings: 3 found (1 high, 1 medium) (4.1s)
[/] 6.2s, 141 requests | Plugins (9/12 checked), Users, JavaScript libraries
```

It only appears when stderr is a terminal; `--no-progress` turns it off.

### Kentico sites

cmsrecon recognizes Kentico (Kentico CMS, Kentico Xperience and Xperience by Kentico) by itself and runs a smaller scan, with the same command:

- **The product and its support status.** Support for Xperience 13 ends on 2026-12-31; earlier releases are not supported any more. This is reported even when the exact version is unknown, if the site has pages that only Xperience 13 and earlier have.
- **Exposed pages:** the administration login, the installer and the staging service endpoint. They are only opened: cmsrecon does not test the staging service's authentication bypasses, and says which Nuclei templates do.
- **JavaScript libraries** with known vulnerabilities, and the response headers.
- **Vulnerabilities** from the CVE List, with their public exploits. Data downloaded before cmsrecon knew Kentico has none: run `cmsrecon update` once.

Most Kentico sites do not show their version (only a generator tag, mostly on free licences, does). Their vulnerabilities are then *possible*: counted, and listed with `--possible`. Ask the site's owner for the version, or look at it in the administration. The CVE List and the researchers' write-up disagree on the hotfixes that fixed CVE-2025-2746 and CVE-2025-2747; treat anything before 13.0.178 as affected by one of them.

The administration of Xperience 13 often runs on another host than the site: scan both. Kentico has no public catalogue of plugins, so `-e` and the plugin, theme and user options do nothing on a Kentico site, and the estimate of `--dry-run` is for a WordPress one.

### Reports

The CLI report ends with a **Summary**: the critical, high and medium findings and the confirmed and likely vulnerabilities, most severe first, so that a long report ends with what matters. When there is no vulnerability data, it says that vulnerabilities were *not checked* rather than "none found".

`-f` chooses the format: `cli` (the default), `json` ([docs/json-report.md](docs/json-report.md)), `html` (one self-contained page with no script and no external file, which prints cleanly) or `md` (Markdown for a ticket or a wiki). Without `-f`, the format follows the `-o` file's extension, so `-o report.html` writes HTML. When the report goes to a file, a short summary is printed on stderr. Everything the target controls (titles, names, URLs) is escaped in the HTML and Markdown reports.

`cmsrecon report scan.json -o scan.html` renders a saved JSON report again in any format, without scanning again.

`--log-requests FILE` writes every request to FILE, one line each with the time, method, status, size, duration, URL and error, tab separated, for an audit trail or to see what a firewall answered.

### Config file

Options you always use go in a config file, one `option = value` per line with the long option names:

```
# cmsrecon defaults
wordfence-key = 0123456789abcdef
proxy = http://127.0.0.1:8080
throttle = 200ms
user-agent = Mozilla/5.0 (assessment by example.org)
```

cmsrecon reads it from `--config FILE`, else from `$CMSRECON_CONFIG`, else from `<user config dir>/cmsrecon/config`: `%AppData%\cmsrecon\config` on Windows, `~/.config/cmsrecon/config` on Linux and `~/Library/Application Support/cmsrecon/config` on macOS. The command line overrides it, and `--config none` skips it. `cmsrecon scan` and `cmsrecon update` each take the options they know from the same file; an option neither knows is an error, so a typo does not go unnoticed.

### Sites behind a CDN, or not in DNS

`--resolve ADDRESS` connects to ADDRESS while keeping the site's name for the Host header, TLS and the scope, like curl's `--resolve`: use it to scan the origin server behind a CDN, or a site not yet in DNS. It also takes `HOST=ADDRESS` (or curl's `HOST:PORT:ADDRESS`), comma separated, for other hosts. `--vhost NAME` is the other way round, as in WPScan: `-u https://10.0.0.5/ --vhost www.example.com` scans www.example.com on 10.0.0.5. A plugin that moved the login page is handled with `--login-uri /my-login/`.

### How plugins and themes are found

By default cmsrecon finds the plugins and themes the site actually uses, then matches vulnerabilities against those, in a few dozen requests. A default scan of a typical site sends about 250 requests in total, most of them for the backup-file checks.

- **Pages:** it reads the homepage, a 404 page and up to 10 more pages, one of each kind (`--crawl N` changes the number). Pages are picked from the sitemaps, one per post type such as a page, a post or a product, and from the homepage's links, one per section. The login page is always read. Only links are followed: nothing is guessed, and links with side effects (add to cart, log out) are skipped. Different templates load different plugins: a shop page shows the payment plugins, a contact page the form plugin, the login page the security and captcha plugins.
- **Asset links and signatures:** in every page read, it looks for `/wp-content/plugins/<name>/` and `/themes/<name>/` links, 160 signatures (HTML comments, generator tags, JavaScript settings, CSS classes, headers, cache folders) and the version hints in `?ver=`.
- **REST API and sitemaps:** the REST API index names the plugins that register routes (`yoast/v1` is Yoast SEO), and the sitemaps' post types name more (`product` is WooCommerce).
- **Directory listings:** one request each to `/wp-content/plugins/` and `/wp-content/themes/`. On a misconfigured server, these list everything installed, inactive plugins included.
- **Versions:** each plugin found gets its `readme.txt` read for its name and version, then its changelog, then the banner at the top of one of its own scripts or stylesheets the pages load (`/*! elementor - v3.5.0 */`). Each theme gets its `style.css` read.
- **Nothing made up:** a name is only a plugin or theme if it looks like a WordPress slug, so template placeholders such as `${slug}` or `%s` in a page's JavaScript are ignored. A plugin known only from a link is checked by requesting the linked file, and dropped when the file is gone (a link left in an old post to a removed plugin). A plugin known only from a hint (a REST namespace or a generator tag that names it) is kept only when its folder or readme answers. The location printed is a folder the site linked to or answered for, never a guessed path.

This is what WPScan does by default (its `--plugins-detection` is `passive`), plus the crawl, the REST API, the sitemaps and the listings, which WPScan does not read.

Inactive plugins load nothing on the pages, so only brute force finds them: `--plugins-detection mixed` (or `--themes-detection mixed`) also requests the folder of every plugin on the `-e` list, one request each. That is thousands of requests: the vulnerable list holds about 17,000 plugins after `cmsrecon update`. As in WPScan, `aggressive` brute-forces without the discovery.

To check only a few plugins or themes you suspect, name them: `--plugins-list akismet,elementor` or `--themes-list astra` (a comma-separated list, or a file with one slug per line and `#` comments). The scan then requests those folders and no others, whatever `--plugins-detection` says. When the site moved its folders and detection misses it, `--wp-content-dir` and `--wp-plugins-dir` set them (a path relative to the target, or a full URL).

For each plugin and theme found, the report says when WordPress.org last saw an update and warns when that was more than two years ago. Outside passive mode it also requests the item's folder, warning when the server lists its files, and its `error_log`, a PHP error log some hosts write next to the failing script that can disclose paths and data. That is two requests per item.

`-e` takes the same choices as WPScan's `--enumerate`: `vp`/`p`/`ap` (vulnerable, popular or all plugins), `vt`/`t`/`at` (themes), `tt` (TimThumb scripts in the folders of the themes and plugins found), `cb` (config backups), `dbe` (database exports), `bf` (backup folders), `u[RANGE]` (users) and `m[RANGE]` (uploaded files: the REST API lists them a hundred at a time, and only when it is closed are the attachment IDs of the range requested one by one; default `m1-100`). The default is `vp,vt,cb,dbe,bf,u`; `tt` and `m` are opt-in because they cost more requests. The plugin and theme lists only matter with brute force. They come from `cmsrecon update`: the vulnerable lists from the vulnerability data, the full lists from WordPress.org. Without them the popular lists are used and the report says so. For the quietest scan, `-e vp,vt,u` skips the backup-file guesses and `--detection-mode passive` reads only the homepage, the 404 page and its feeds.

`--detection-mode` works as in WPScan: `passive` only reads pages the scan fetches anyway, `aggressive` only runs the checks that request specific paths, and `mixed` (the default) runs both. `-v` shows how each finding was detected and how confident cmsrecon is. The JSON format is documented in [docs/json-report.md](docs/json-report.md).

The default User-Agent is `cmsrecon/<version>`, so the scan is easy to find in the target's logs; `--random-user-agent` or `--user-agent` changes it. `--stealthy`, as in WPScan, is `--random-user-agent --detection-mode passive`. Only an explicit `--proxy` is used: `HTTP_PROXY` and similar variables are ignored.

### Reading the vulnerabilities

Each vulnerability has a verdict:

- **confirmed:** the detected version is in the affected range, and the version is certain.
- **likely:** the version is in the range but less certain, or the sources disagree. Also used when the version is unknown but every release up to the latest is affected, since then any installed version is. A likely vulnerability always carries a note that says why, such as "The version (1.3.9) was detected with 40% confidence only: check it before relying on this".
- **possible:** the version is unknown, or only a secondary source puts it in the range.

A plugin with no known version "may" be affected by every vulnerability ever published for it, often dozens. Listing them all buries the ones that matter, so the possible ones are summed up in one line per plugin or theme:

```
[+] wpforms-lite (confidence 80%)
    | Version: unknown (the latest is 1.9.2)
    | Possible vulnerabilities: 23 (2 critical, 6 high), all fixed in 1.8.9 (not listed: the version is unknown; --possible lists them)
```

`--possible` lists them in full, in the CLI and in the JSON report. The JSON report always has the summary in `possible_vulnerabilities`.

Each plugin says how it was found and where its version came from, with a URL you can open to check both:

```
[!] goodlayers-core (confidence 99%)
    | Found by: https://example.com/wp-content/plugins/goodlayers-core/plugins/style.css?ver=1.3.9, referenced by https://example.com/
    | Version: 1.3.9 (confidence 40%)
    | Version from: ?ver= on the plugin's assets: https://example.com/wp-content/plugins/goodlayers-core/plugins/style.css?ver=1.3.9 (weak: plugins and themes do not always set ?ver= to their version; check it)
```

The plugin's folder itself (`/wp-content/plugins/goodlayers-core/`) is not a page: most servers answer 404 or 403 for it, which is normal and does not mean the plugin is absent. `-v` shows the folder and every signal. The surest ways to know a plugin's version, strongest first: `--wp-auth` (the exact list from the site itself); the hashes of its files against WordPress.org's checksums ("File hashes", 95%: the files are those of that release, whatever any text says); its readme's stable tag or a tag the plugin prints itself (80%); the version in the data it passes to its script (60%); its changelog, a file banner, its translation template (50-60%); and last `?ver=`.

`?ver=` is whatever number the plugin passed when it loaded the file, for CSS and JavaScript alike. A plugin that passes none gets the WordPress version (`?ver=7.1.4` on a 7.1.4 site), and a file of an integration with another plugin, such as `thegem-elements-elementor/inc/elementor/…`, usually carries that plugin's version (Elementor's); cmsrecon leaves both out. The same value on several of the plugin's own files is the best `?ver=` evidence, a meta generator tag, readme or changelog is better still, and `--wp-auth` gives the exact version. A version from the `?ver=` of one file (40%) is the weakest the report shows: a plugin often sets it to its version, but a theme or a caching plugin may set it to something else, so check it (in the plugin's readme or changelog if they are reachable, or with the site's owner) before reporting a likely vulnerability that depends on it.

### Public exploits and proofs of concept

After `cmsrecon update`, each vulnerability lists the public exploits for its CVEs, most trustworthy first: Metasploit modules (with the module to `use`), Exploit-DB entries (marked when Exploit-DB verified them), Nuclei templates (to confirm the finding with `nuclei -id CVE-…`), Exploit-DB and Packet Storm links from the advisory, and up to five GitHub repositories from PoC-in-GitHub:

```
|   [CRITICAL] WordPress File Manager 6.0-6.8 - Unauthenticated Remote Code Execution
|     confirmed - CVE-2020-25213 - CVSS 9.8 - fixed in 6.9
|     Public exploits: 1 Metasploit module, 2 Exploit-DB entries (1 verified), 1 Nuclei template, 5 GitHub repositories (unreviewed)
|       Metasploit: exploit/multi/http/wp_file_manager_rce - https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/wp_file_manager_rce.rb
|       Exploit-DB, verified: WP-file-manager v6.9 - Unauthenticated Arbitrary File Upload leading to RCE - https://www.exploit-db.com/exploits/51224
|       Exploit-DB: WordPress Plugin Wp-FileManager 6.8 - RCE - https://www.exploit-db.com/exploits/49178
|       6 more: -v lists them
```

How it works: `cmsrecon update` downloads four public indexes (Exploit-DB's list of exploits, the Metasploit Framework's module list, the list of Nuclei templates and the PoC-in-GitHub list) and keeps, for every CVE they name, a link to each exploit. A scan then looks up the CVEs of each vulnerability it matched. Nothing about exploits is fetched during a scan.

The matching is by CVE, which works well for Metasploit (117 of its 127 WordPress modules name one) but misses most of Exploit-DB: only about a third of its WordPress exploits name a CVE. Those that do not are matched by name instead: an entry titled "WordPress Plugin Total Upkeep 1.14.9 - …" is shown under the plugin whose slug, readme name or WordPress.org name it names, word for word, when its version can include the detected one. The name has to be followed by a version, so "Contact Form 7 to Database Extension" is not taken for Contact Form 7, and words must match exactly, so the old "wp-FileManager" plugin is not taken for "WP File Manager". These show apart from the vulnerabilities, as "Exploits that name this plugin but no CVE", because a name match is weaker than a CVE.

These are links only: cmsrecon never downloads or runs exploit code. GitHub repositories are unreviewed, and some fake proofs of concept have carried malware, so read any code before running it, and only against systems you are authorized to test.

### Exit codes

`cmsrecon scan`:

| Code | Meaning |
|---|---|
| 0 | The scan completed |
| 1 | cmsrecon failed, e.g. the report file could not be written |
| 2 | Invalid command line |
| 3 | A pre-flight check stopped the scan: unreachable, authentication required, 403, a redirect to an out-of-scope host, neither WordPress nor Kentico, hosted on WordPress.com, or an unfinished install. The report says why |
| 4 | The scan reached `--max-scan-duration`; the partial report is still written |
| 5 | The scan completed and found confirmed or likely vulnerabilities (possible ones do not count), as WPScan's exit code 5 |
| 6 | The target kept failing or refusing requests (a rate limit, a firewall, an outage), so the scan stopped instead of reporting "nothing found"; the partial report is still written and its notices say what happened |
| 130 | Interrupted with Ctrl-C; the partial report is still written |

`cmsrecon update` exits with 0 when every requested source was updated or skipped (Wordfence without a key), 1 when a source failed (the others are still updated), 2 for an invalid command line and 130 when interrupted. `cmsrecon report` exits with 0, 1 when the file is not a cmsrecon JSON report or cannot be written, and 2 for an invalid command line.

## What it checks

- **Pre-flight:** reachability, redirects, WordPress and [Kentico](#kentico-sites) detection, unfinished installs
- **Interesting findings:** exposed logs, dumps, backup folders, readme, directory listings, XML-RPC, open registration, multisite, a Git repository, an environment file, a `phpinfo()` page, a PHP error log, the database repair page, PHP errors shown to visitors, end-of-life PHP, missing security headers and more
- **WordPress core version** from feeds, meta tags, assets, the emoji settings, `readme.html`, `wp-links-opml.php`, the install page and the hashes of its static files (compared with WordPress.org's checksums of every release since 3.0), cheapest first, stopping once the version is settled
- **Plugin versions** from readmes, changelogs, the data plugins pass to their scripts, file banners, translation templates and, for every plugin WordPress.org hosts, the hashes of its files against WordPress.org's checksums of each release
- **Themes and plugins:** discovery from a small crawl, sitemaps, REST API namespaces, 160 passive signatures (130 plugins) and directory listings, with optional brute force; versions from readmes, changelogs, file banners, `style.css` and `?ver=`, whether each is outdated or abandoned, and whether its folder lists files or exposes an error log
- **JavaScript libraries:** jQuery, Bootstrap, Lodash, Moment and 60 more, from script URLs and version banners
- **Users:** REST API, oEmbed, feeds, sitemaps and author IDs
- **TimThumb** (`-e tt`): the vulnerable image script old themes and plugins bundled, with its version
- **Media** (`-e m`): uploaded files from the REST API or attachment IDs, documents and archives listed first
- **Exposed backups:** `wp-config.php` copies, database exports and backup plugin folders
- **Authenticated inventory:** the exact plugin and theme list via an Application Password (`--wp-auth`)
- **Vulnerabilities** for core, themes, plugins, JavaScript libraries and TimThumb, with links to public exploits and proofs of concept, each with a verdict: **confirmed** (the detected version is affected), **likely** (affected, but the version is less certain or the sources disagree) or **possible** (the version is unknown; summed up per plugin, listed with `--possible`)

[docs/checks.md](docs/checks.md) lists every check, the request it makes, the WPScan finder it corresponds to, and its planned release. Its last section compares cmsrecon with WPScan feature by feature.

## Vulnerability data

| Source | Needs | Used for |
|---|---|---|
| [Wordfence Intelligence](https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/) v3 feed | A free API key from your Wordfence account (`WORDFENCE_API_KEY` or `--wordfence-key`) | Primary vulnerability database |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Nothing | Cross-checking version ranges; the only source without a Wordfence key |
| [WordPress.org API](https://codex.wordpress.org/WordPress.org_API) | Nothing | Latest versions, popular slugs, every slug for `-e ap`/`at` |
| [retire.js](https://github.com/RetireJS/retire.js) database | Nothing | Vulnerable JavaScript libraries |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb), [Metasploit](https://github.com/rapid7/metasploit-framework), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Nothing | Public exploits and proofs of concept by CVE (`exploits`, about 30 MB) |
| [WordPress.org checksums](https://codex.wordpress.org/WordPress.org_API#Checksum) | Nothing | Core version from file hashes (`corehashes`). The first update asks for every release since 3.0, several hundred small requests; later ones only for new releases |

Without a Wordfence key, the vulnerabilities come from the CVE List alone. Its records name the affected plugin less reliably (cmsrecon reads the slug from package names, wordpress.org, Trac, Patchstack, WPScan and Wordfence links, and as a last resort from the product name), so expect fewer matches.

Data from each source remains subject to that provider's terms.

## Disk space and downloads

The data directory holds about 10 to 25 MB once everything is downloaded; `cmsrecon update` prints the size of each source and the total. The first full update downloads about 600 MB, most of it the CVE List, and needs about 1 GB of free space while the CVE List is read: its archive and the archive inside it are saved to the data directory, read, then deleted (an update that was killed leaves them behind; the next one deletes them).

| Source | Downloaded | Kept on disk | When |
|---|---|---|---|
| Wordfence (`wordfence`) | The whole feed, read as it arrives and not saved | A few MB | Every update |
| CVE List (`cve`) | About 500 MB, saved while it is read | A few MB: the WordPress records only | Only when a new daily release is out |
| WordPress.org (`wporg`) | About 15 MB | About 2 MB | Every update |
| retire.js (`retirejs`) | 0.6 MB | 0.6 MB (measured) | Every update |
| Public exploits (`exploits`) | About 30 MB | 1.3 MB (measured) | Every update |
| Core checksums (`corehashes`) | The first time several hundred small requests; then one per new release | A few MB | New releases only |

During a scan, a plugin whose version stays uncertain is compared with the checksums WordPress.org publishes for each of its releases. Only the plugin's name is sent to WordPress.org, never anything about the target, through `--proxy` when one is set; the answers (a few KB per release) are cached in `plugin-checksums/` in the data directory, so each is asked once. `--offline` turns this off: the scan then talks to the target only.

The figures marked measured come from a real update; the others are estimates, and the update's own output gives the real ones. To save bandwidth, leave the CVE List out once you have a Wordfence key, since it is then only a cross-check: `cmsrecon update --sources wordfence,wporg,retirejs,exploits,corehashes`. Deleting the data directory is safe: the next update downloads everything again.

## Roadmap

**v1**

- [x] Command-line options and scan plan (`--dry-run`)
- [x] HTTP client: proxy, authentication, headers, throttling, scope
- [x] Pre-flight checks
- [x] Interesting findings
- [x] WordPress core version from feeds, meta tags, asset versions and readme
- [x] WordPress core version from file hashes (WordPress.org's checksums of every release)
- [x] Main theme and its version
- [x] Theme and plugin discovery with version evidence
- [x] User enumeration
- [x] Config backups, database exports, backup folders
- [x] REST API inventory (`--wp-auth`)
- [x] Vulnerability database (`cmsrecon update`) and matching
- [x] JavaScript library detection (moved up from v1.1)
- [x] TimThumb and media enumeration, `--max-scan-duration` (moved up from v1.1)
- [x] Links to public exploits and proofs of concept
- [x] CLI and JSON reports
- [x] HTML and Markdown reports, `cmsrecon report` (moved up from v1.1)
- [x] Config file, `--resolve` and `--vhost`, `--log-requests`, WPScan option names
- [x] Quiet-first scan order, `--rate`, automatic slowdown and pauses, `--aggressive`
- [x] Basic Kentico support: detection, exposed pages, support status, vulnerabilities
- [x] Plugin versions from WordPress.org's checksums, script data and translation templates

**v1.1:** theme hash fingerprinting, closed-plugin detection, SARIF reports.

## Not affiliated with WPScan

cmsrecon is an independent, clean-room project. It is not affiliated with WPScan or Automattic, and it uses no WPScan code or WPScan data files.

## License

[MIT](LICENSE)
