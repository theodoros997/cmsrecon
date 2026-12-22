# JSON report

`cmsrecon scan -f json` writes one JSON object, to stdout or to the file given with `-o`. This page describes every field.

**Stability.** `schema_version` is `1`. Fields are never removed, renamed or given a new meaning without bumping it; new fields can appear at any time, so ignore the ones you do not know. Finding IDs, stop codes, severities and modes are stable identifiers. The `method`, `title`, `message` and `entries` strings are written for people and may be reworded, so do not match on them.

Lists are always arrays (`[]` when empty), never `null`. Objects documented as "or null" are `null` when the scan did not get that far or found nothing.

## Top level

| Field | Type | Description |
|---|---|---|
| `schema_version` | integer | Version of this format, currently `1` |
| `tool` | object | `name` (`"cmsrecon"`), `version`, `user_agent` (the User-Agent the scan sent) |
| `target` | [Target](#target) | What was scanned |
| `detection_mode` | string | `passive`, `mixed` or `aggressive` |
| `started_at`, `finished_at` | string | RFC 3339 UTC timestamps, second precision |
| `status` | string | `completed`, `stopped` (a pre-flight check stopped the scan, see `stop`), `interrupted` (Ctrl-C; results are partial), `timed_out` (`--max-scan-duration` ran out; results are partial) or `blocked` (the target kept failing or refusing requests, so the scan stopped; results are partial, see `notices`) |
| `stop` | [Stop](#stop) or null | Why the scan stopped early |
| `web_server` | object or null | `header`: the homepage's `Server` header (empty when absent); `family`: `apache`, `nginx`, `iis` or `unknown` |
| `wordpress` | object or null | `detected` (boolean; `false` only when `--force` scanned anyway), `content_url` (the wp-content directory, omitted when it was not seen), `evidence` ([Evidence](#evidence) list) |
| `kentico` | [Kentico](#kentico) | Set when the site runs Kentico; omitted otherwise. `wordpress`, `version` and `main_theme` are then null, and the core, theme, plugin and user lists empty |
| `interesting_findings` | [Finding](#finding) list | In the order of the table below |
| `version` | [Version](#version) or null | WordPress core version; null when the scan stopped first. `latest` and `outdated` are set when the WordPress.org data is downloaded |
| `core_vulnerabilities` | [Vulnerability](#vulnerability) list | Core vulnerabilities that apply to `version`; empty when the version is unknown. Without `--possible`, only `confirmed` and `likely` ones |
| `core_possible_vulnerabilities` | [PossibleVulns](#possiblevulns) | A summary of the possible core vulnerabilities; omitted when there are none |
| `main_theme` | [Theme](#theme) or null | Null when not detected, in aggressive mode (its signals are passive) or when the scan stopped first. With `--wp-auth`, the active theme |
| `themes` | [Theme](#theme) list | The other installed themes found, without the main theme and its parent; sorted by slug |
| `plugins` | [Plugin](#plugin) list | Sorted by slug |
| `js_libraries` | [JSLibrary](#jslibrary) list | Sorted by name |
| `users` | [User](#user) list | Sorted by ID, then name; empty unless users were enumerated (`-e u`) |
| `timthumbs` | [Timthumb](#timthumb) list | Empty unless TimThumb was enumerated (`-e tt`) |
| `media` | [Media](#media) list | Sorted by ID; empty unless media were enumerated (`-e m`) |
| `vulnerability_data` | object or null | The data the scan matched against: `directory` (the `--data-dir`) and `sources`, a list of `name` (`wordfence`, `cve`, `wporg`, `retirejs` or `exploits`), `updated_at` (RFC 3339) and `entries` (vulnerabilities, slugs, libraries, or CVEs with a public exploit). `sources` is empty before `cmsrecon update` |
| `vulnerability_counts` | object | `confirmed`, `likely` and `possible`: the vulnerabilities of every component by verdict. `possible` counts the summed-up ones too (see `possible_vulnerabilities`) |
| `summary` | [Summary](#summary) | The most serious findings and vulnerabilities, most severe first |
| `scan_options` | [ScanOptions](#scanoptions) | How the scan was run |
| `notices` | string list | Things the user should know, e.g. missing or stale vulnerability data, or a list that replaced another |
| `errors` | list | Requests that failed (`url`, `error`). A failed request does not stop the scan; the check that needed it reports nothing |
| `stats` | object | `requests`, `bytes_sent`, `bytes_received` (measured on the network connections, so including headers, TLS and proxy overhead), `elapsed_seconds`, `retries` (requests sent again after a network error, a 429 or a 502-504), `blocked` (answers that were a rate limit, an overload or a firewall block page), `failed_requests` (`errors` lists the first 100), `not_found` (answers that were 404 or 410: the part of the scan a site's logs show as probing), `slowdowns` (times the scan slowed down because the target struggled) and `pauses` (pauses it took after several bad answers in a row) |

## Target

| Field | Type | Description |
|---|---|---|
| `url` | string | The URL from the command line, normalized (scheme added, path ending in `/`) |
| `effective_url` | string | The URL scanned after followed redirects |
| `redirects` | list | Homepage redirects seen during pre-flight: `from`, `to`, `status` (HTTP code), `followed` (boolean) and `reason`: `in_scope` (followed: the target host or a `--scope` domain), `follow_redirect` (followed because of `--follow-redirect`) or `out_of_scope` (not followed; the scan stopped) |
| `scope` | string list | In-scope hosts; `*.example.com` entries cover subdomains |

## Stop

| Field | Type | Description |
|---|---|---|
| `code` | string | One of the codes below |
| `message` | string | What happened |
| `hint` | string | What to do about it; omitted when there is nothing to suggest |

| Code | Meaning |
|---|---|
| `connection_failed` | The homepage could not be fetched (DNS, TCP, TLS or timeout error) |
| `blocked` | The homepage was a rate limit, an overload or a firewall challenge; the hint says what to do. `--force` scans anyway |
| `http_auth_required` | HTTP 401; use `--http-auth`, or the credentials given were rejected |
| `proxy_auth_required` | HTTP 407 from the proxy |
| `forbidden` | HTTP 403 on the homepage without `--force` |
| `redirect` | The homepage redirects to an out-of-scope host without `--follow-redirect`, or keeps redirecting (a loop or more than 10 redirects) |
| `not_wordpress` | No WordPress or Kentico signal, without `--force` |
| `wordpress_com` | The site is hosted on WordPress.com |
| `unfinished_install` | The homepage redirects to the installer; the `unfinished-install` finding has the details |

## Evidence

One signal behind a finding, version or theme.

| Field | Type | Description |
|---|---|---|
| `method` | string | How it was found, e.g. `Meta generator`, `X-Pingback header`, `Direct access` |
| `mode` | string | `passive` (read from a page the scan fetches anyway: the homepage, the 404 page, the feeds and REST API index it links to) or `aggressive` (from a request the scan made for the check: a specific path, or a page the discovery crawl read) |
| `url` | string | The page or file the signal came from; omitted when not applicable |
| `value` | string | What the signal said, e.g. a version number or header value; omitted when empty |
| `confidence` | integer | 0-100 |

## Kentico

| Field | Type | Description |
|---|---|---|
| `product` | string | As closely as the evidence allows, e.g. `Kentico Xperience 13`, `Kentico 12 or earlier`, `Kentico (Xperience 13 or earlier)` or `Kentico` |
| `legacy` | boolean | It has pages or files that only Xperience 13 and earlier have |
| `confidence` | integer | 0-100 |
| `version` | [Version](#version) | `number` is empty when unknown, which is usual |
| `evidence` | [Evidence](#evidence) list | How it was detected, strongest first |
| `web_forms` | [Evidence](#evidence) list | What shows that the site is built with the Portal Engine or ASPX templates, so runs Kentico 12 or earlier; omitted when nothing does |
| `pages` | list | Kentico's own pages the scan looked for: `name`, `url`, `result` (`found`, `not found`, `blocked`, `redirected`, `unclear` or `no answer`), `status` (HTTP) and `redirects_to`. Empty in passive mode |
| `vulnerabilities_checked` | boolean | `false` when the data has no Kentico vulnerabilities to match |
| `vulnerabilities` | [Vulnerability](#vulnerability) list | Without `--possible`, only `confirmed` and `likely` ones |
| `possible_vulnerabilities` | [PossibleVulns](#possiblevulns) | A summary of the possible ones; omitted when there are none |

With an unknown version, the vulnerabilities can have two more fields: `newest_affected_major`, the newest major version affected (omitted without a limit), and `fixed_in_each`, a list that replaces `fixed_in` when several release lines have a fix of their own.

## Finding

| Field | Type | Description |
|---|---|---|
| `id` | string | Stable identifier from the table below |
| `title` | string | One-line summary |
| `severity` | string | `info`, `low`, `medium`, `high` or `critical` |
| `url` | string | Where it is |
| `confidence` | integer | 0-100. With several signals they are combined as independent probabilities: 60% and 80% give 92% |
| `entries` | string list | Interesting details: robots.txt rules, header lines, listed files, … |
| `data` | object | Machine-readable details, only for the IDs that list keys below; omitted otherwise |
| `references` | string list | Further reading |
| `evidence` | [Evidence](#evidence) list | How it was detected, strongest first |

| ID | Severity | `data` keys |
|---|---|---|
| `unfinished-install` | critical | |
| `kentico-installer` | high | |
| `kentico-support` | medium; low until the support of Xperience 13 ends | |
| `kentico-staging`, `kentico-login` | low | |
| `verbose-errors` | medium; low when only versions are shown | |
| `weak-tls` | low | |
| `cookie-flags` | info; low for a session cookie | |
| `kentico-hardening`, `firewall`, `missing-integrity` | info | |
| `headers` | info | |
| `robots-txt` | info | |
| `xmlrpc` | info; low when `pingback.ping` or `system.multicall` is exposed | `methods` (integer), `pingback_ping`, `system_multicall` (booleans); present only when `system.listMethods` returned a method list |
| `readme` | info | |
| `debug-log` | high | |
| `full-path-disclosure` | low | `path` (string) |
| `backup-db` | medium; high with directory listing | |
| `duplicator-installer-log` | medium | |
| `multisite` | info | |
| `mu-plugins` | info; low with directory listing | |
| `registration` | low | |
| `upload-directory-listing` | medium | |
| `tmm-db-migrate` | high; low for an empty archive | |
| `upload-sql-dump` | high | |
| `emergency-password-reset` | high | |
| `wp-cron` | info | |
| `php-disabled` | high | `wp_version` (string, from the leaked `version.php`) |
| `fantastico-fileslist` | medium | |
| `search-replace-db2` | high | |
| `security-headers` | info | `missing` (string list: the header names) |
| `php-end-of-life` | medium | `version`, `branch`, `end_of_life` (strings; the date security support ended) |
| `displayed-errors` | medium | |
| `git-repository` | high | |
| `env-file` | high; critical when a name looks like a secret. The names are in `entries`; values are never reported | |
| `phpinfo` | medium | |
| `php-error-log` | medium | |
| `db-repair-page` | medium | |
| `svn-repository`, `htpasswd`, `deploy-config`, `site-archive` | high (`--aggressive` only) | |
| `adminer` | medium (`--aggressive` only) | |
| `ds-store` | low (`--aggressive` only) | |
| `config-backup` | critical when it defines `DB_PASSWORD`, high otherwise | `constants` (string list: the WordPress constants the copy defines; their values are never reported). One finding per file |
| `db-export` | high for SQL, medium for an archive | One finding per file |
| `backup-folder` | high; low for an empty listing | One finding per folder |

The last three come from `-e cb`, `dbe` and `bf`. [checks.md](checks.md#interesting-findings) describes what each check requests and matches.

## Version

| Field | Type | Description |
|---|---|---|
| `number` | string | The detected version; empty when unknown |
| `confidence` | integer | Combined confidence of `number`; 0 when unknown |
| `latest` | string | The latest release according to the WordPress.org data; omitted when unknown |
| `outdated` | boolean | `number` is older than `latest`; omitted when false |
| `candidates` | list | Every version number seen (`number`, `confidence`), most likely first. The first one is `number` when its confidence is at least 40 |
| `evidence` | [Evidence](#evidence) list | Every signal, with the version it reported in `value` |

## Theme

| Field | Type | Description |
|---|---|---|
| `slug` | string | Directory name under `themes/` |
| `location` | string | The theme directory URL |
| `style_url` | string | Its `style.css` |
| `confidence` | integer | Combined confidence that this is the active theme |
| `name`, `theme_uri`, `author`, `author_uri` | string | From the `style.css` header; omitted when not read (passive mode) or empty |
| `version` | [Version](#version) | The theme version; `number` is empty when unknown |
| `parent` | Theme | The parent of a child theme; omitted otherwise. Its own `parent` is always omitted |
| `evidence` | [Evidence](#evidence) list | Why this theme was chosen (main theme), or how it was found (other themes) |
| `last_updated` | string | When WordPress.org last saw an update, `YYYY-MM-DD`; omitted when unknown (not on WordPress.org, or no `cmsrecon update`) |
| `warnings` | string list | What its folder exposes (a directory listing, a PHP `error_log`), and whether it looks abandoned (no update on WordPress.org for two years) |
| `vulnerabilities` | [Vulnerability](#vulnerability) list | Strongest verdict first. Without `--possible`, only `confirmed` and `likely` ones |
| `possible_vulnerabilities` | [PossibleVulns](#possiblevulns) | A summary of the `possible` ones; omitted when there are none |
| `exploits` | [Exploit](#exploit) list | As for plugins: Exploit-DB entries that name the theme but no CVE |

## Plugin

| Field | Type | Description |
|---|---|---|
| `slug` | string | Directory name under `plugins/` |
| `name` | string | From its readme; omitted when not read |
| `location` | string | The plugin directory URL, only when the site linked to it or it answered; omitted for a plugin known only from a hint such as a REST namespace or a signature, rather than guessing the path |
| `readme_url` | string | The readme that was read; omitted when none was found |
| `confidence` | integer | Combined confidence that the plugin is installed |
| `version` | [Version](#version) | `number` is empty when unknown |
| `evidence` | [Evidence](#evidence) list | How it was found, strongest first |
| `last_updated` | string | As for themes |
| `warnings` | string list | As for themes |
| `vulnerabilities` | [Vulnerability](#vulnerability) list | Strongest verdict first. Without `--possible`, only `confirmed` and `likely` ones |
| `possible_vulnerabilities` | [PossibleVulns](#possiblevulns) | A summary of the `possible` ones; omitted when there are none |
| `bundled_files` | list | Files the plugin copied from another product, by the build banner at their top (`/*! elementor - v3.18.0 - 20-12-2023 */`): `name` (the product the banner names), `version` (that product's when the file was built), `date` (as the banner writes it; omitted when it has none) and `url`. The version is neither the plugin's nor that product's on the site; the date is a floor for the plugin's own release. Omitted when none was seen |
| `exploits` | [Exploit](#exploit) list | Exploit-DB entries that name the plugin and a version that can include the detected one, but no CVE: matched by name, so they may not apply. Omitted when there are none |

## PossibleVulns

The vulnerabilities that only may apply to a plugin or theme, because its version is unknown or only a secondary source puts it in the affected range. A plugin of unknown version can have dozens; the summary keeps the report readable. `--possible` lists them in `vulnerabilities` as well.

| Field | Type | Description |
|---|---|---|
| `count` | integer | How many |
| `critical`, `high` | integer | How many of them are rated critical or high |
| `fixed_in` | string | The version that fixes all of them; omitted when one has no known fix |
| `with_exploits` | integer | How many of them have a public exploit |
| `unauthenticated` | integer | How many of them need no account |
| `listed` | boolean | Whether they are also in `vulnerabilities` (`--possible`) |

## JSLibrary

| Field | Type | Description |
|---|---|---|
| `name` | string | The library, named as in the retire.js repository (`jquery`, `jquery-ui`, `bootstrap`, `moment.js`, …) |
| `version` | [Version](#version) | `number` is empty when unknown |
| `urls` | string list | Where it was seen, at most five |
| `bundled_with_core` | boolean | The copy WordPress ships in `wp-includes`, updated with WordPress; omitted when false. Each copy of a library (another version, in a plugin) is its own entry |
| `vulnerabilities` | [Vulnerability](#vulnerability) list | Only matched when the version is known |

## User

| Field | Type | Description |
|---|---|---|
| `id` | integer | The user ID; omitted when unknown |
| `username` | string | The login slug from author URLs, the REST API or sitemaps, usually the login name; omitted when only the display name was seen |
| `display_name` | string | Omitted when unknown |
| `confidence` | integer | Combined confidence |
| `evidence` | [Evidence](#evidence) list | How it was found |

## Vulnerability

| Field | Type | Description |
|---|---|---|
| `title` | string | |
| `verdict` | string | `confirmed`, `likely` or `possible`; see [checks.md](checks.md#vulnerabilities) |
| `severity` | string | `critical`, `high`, `medium` or `low`; omitted when the source does not rate it |
| `cvss` | number | CVSS base score; omitted when unknown |
| `cvss_vector` | string | Omitted when unknown |
| `cve` | string list | CVE IDs |
| `cwe` | string | e.g. `CWE-434 Unrestricted Upload of File with Dangerous Type`; omitted when unknown |
| `affected_versions` | string list | The primary source's ranges, for people: `<= 5.3.1`, `4.2 - 4.2.34`, `>= 9.0.0, < 9.1.2`, `all versions` |
| `fixed_in` | string | The first fixed version above the detected one, or the lowest fixed version; omitted when none is known |
| `unfixed` | boolean | The source says no fix exists; omitted when false |
| `published` | string | `YYYY-MM-DD`; omitted when unknown |
| `access` | object | What the attack needs, read from the advisory's title ("Authenticated (Contributor+)") and its CVSS vector; omitted when neither says, and for JavaScript libraries. `authentication`: `none` (no account), `low` (an ordinary account: subscriber, contributor, author) or `high` (editor, administrator); omitted when unknown. `role`: the lowest role the advisory names, in lower case (`subscriber`, `contributor`, `author`, `editor`, `administrator`, `shop manager`, …); omitted when it names none. `user_interaction`: `true` when a victim has to act (CSRF, reflected XSS); omitted when false. `open_registration`: `true` when the vulnerability needs a Subscriber account and the scan found registration open on the site, so anyone can get one; omitted when false |
| `sources` | string list | `wordfence`, `cve` or `retirejs`, primary first |
| `note` | string | Why the verdict is not `confirmed`, e.g. the sources disagree on the affected versions, or the version is unknown but every version up to the latest is affected; omitted otherwise |
| `references` | string list | Advisory and patch links |
| `exploits` | [Exploit](#exploit) list | Public exploits and proofs of concept for its CVEs, most trustworthy first; omitted when there are none |

## Exploit

A link to public exploit code. cmsrecon never downloads or runs it.

| Field | Type | Description |
|---|---|---|
| `source` | string | `metasploit`, `exploitdb`, `nuclei`, `packetstorm` or `github` (PoC-in-GitHub: unreviewed, some are fake or malicious) |
| `url` | string | Where it is |
| `title` | string | Its title; omitted when unknown |
| `ref` | string | What to run: the Metasploit module (`exploit/multi/http/wp_file_manager_rce`) or the Nuclei template ID; omitted otherwise |
| `verified` | boolean | Exploit-DB tested it; omitted when false |

## Timthumb

| Field | Type | Description |
|---|---|---|
| `url` | string | The script |
| `version` | [Version](#version) | From its error page; `number` is empty when it does not print one |
| `evidence` | [Evidence](#evidence) list | |
| `vulnerabilities` | [Vulnerability](#vulnerability) list | CVE-2011-4106 (before 2.0) and CVE-2014-4663 (2.0 to 2.8.13, likely: it needs WebShot, off by default); `sources` is `["cmsrecon"]` |

## Media

| Field | Type | Description |
|---|---|---|
| `id` | integer | The attachment ID |
| `url` | string | The file; omitted when only its attachment page was seen |
| `page_url` | string | Its attachment page; omitted when unknown |
| `mime_type`, `title` | string | From the REST API; omitted otherwise |
| `evidence` | [Evidence](#evidence) list | `REST API` or `Attachment ID` |

## Summary

| Field | Type | Description |
|---|---|---|
| `vulnerabilities_checked` | boolean | `false` when there was no vulnerability data (Wordfence or CVE List): then an empty `risks` does not mean "not vulnerable" |
| `risks` | Risk list | At most 15: the `critical`, `high` and `medium` findings, and the `confirmed` and `likely` vulnerabilities of every component. Sorted by severity, then by how easy they are to reach (no account before an account, an account anyone can register before one that has to be given, no victim's action before one), then those with a public exploit, then confirmed before likely |
| `more_risks` | integer | Risks left out of the list |

Each Risk has `severity` (`critical`, `high`, `medium`, `low`, or empty when unrated), `kind` (`finding` or `vulnerability`), `title`, and for vulnerabilities `component` (e.g. `plugin contact-form-7 5.3.1`, `WordPress 6.4.2`, `library jquery 1.12.4`), `verdict`, `access` (what the attack needs, in a few words: `no account needed`, `needs Contributor+`), `cve` and `public_exploit` (`true` when an exploit or proof of concept is linked). Findings have their `url`. Empty fields are omitted.

## ScanOptions

The options the scan ran with, for a report's method section. Secrets are never recorded: `proxy`, `http_auth` and `wp_auth` only say whether they were used.

| Field | Type | Description |
|---|---|---|
| `enumerate` | string | `-e` as given, e.g. `vp,vt,cb,dbe,bf,u` or `+tt` |
| `detection_mode`, `plugins_detection`, `themes_detection` | string | `passive`, `mixed` or `aggressive` |
| `crawl_pages` | integer | `--crawl` |
| `plugins_list`, `themes_list` | string list | `--plugins-list`, `--themes-list`; omitted when not given |
| `wp_content_dir`, `wp_plugins_dir`, `login_uri` | string | Omitted when not given |
| `scope` | string list | `--scope`; omitted when not given |
| `resolve` | object | Host name to the address connected to (`--resolve`, `--vhost`); omitted when not given |
| `threads` | integer | Concurrent requests |
| `throttle`, `timeout`, `max_scan_duration` | string | Go durations, e.g. `500ms`, `1m0s`; `throttle` and `max_scan_duration` are omitted when not set |
| `rate` | number | Most requests per second (`--rate`); omitted when there is no limit |
| `aggressive` | boolean | `--aggressive`: every check and the full lists |
| `offline` | boolean | `--offline`: WordPress.org was not asked for plugin checksums |
| `proxy`, `http_auth`, `wp_auth` | boolean | Whether a proxy, HTTP authentication or an Application Password was used |
| `config_file` | string | The config file whose defaults were applied; omitted when none |

## Example

Abridged output of a mixed-mode scan:

```json
{
  "schema_version": 1,
  "tool": { "name": "cmsrecon", "version": "v0.1.0", "user_agent": "cmsrecon/v0.1.0" },
  "target": {
    "url": "http://blog.example.com/",
    "effective_url": "https://blog.example.com/",
    "redirects": [
      { "from": "http://blog.example.com/", "to": "https://blog.example.com/", "status": 301, "followed": true }
    ],
    "scope": ["blog.example.com"]
  },
  "detection_mode": "mixed",
  "started_at": "2026-10-20T10:00:00Z",
  "finished_at": "2026-10-20T10:00:04Z",
  "status": "completed",
  "stop": null,
  "web_server": { "header": "nginx/1.25.3", "family": "nginx" },
  "wordpress": {
    "detected": true,
    "content_url": "https://blog.example.com/wp-content/",
    "evidence": [
      { "method": "Meta generator", "mode": "passive", "url": "https://blog.example.com/", "value": "WordPress 6.4.2", "confidence": 100 }
    ]
  },
  "interesting_findings": [
    {
      "id": "xmlrpc",
      "title": "XML-RPC is enabled",
      "severity": "low",
      "url": "https://blog.example.com/xmlrpc.php",
      "confidence": 100,
      "entries": ["system.listMethods: 80 methods exposed", "pingback.ping is exposed: …"],
      "data": { "methods": 80, "pingback_ping": true, "system_multicall": true },
      "references": ["https://codex.wordpress.org/XML-RPC_Pingback_API"],
      "evidence": [
        { "method": "system.listMethods", "mode": "aggressive", "url": "https://blog.example.com/xmlrpc.php", "value": "80 methods", "confidence": 100 }
      ]
    }
  ],
  "version": {
    "number": "6.4.2",
    "confidence": 92,
    "candidates": [{ "number": "6.4.2", "confidence": 92 }],
    "evidence": [
      { "method": "RSS feed generator", "mode": "passive", "url": "https://blog.example.com/feed/", "value": "6.4.2", "confidence": 80 },
      { "method": "Meta generator", "mode": "passive", "url": "https://blog.example.com/", "value": "6.4.2", "confidence": 60 }
    ]
  },
  "core_vulnerabilities": [],
  "main_theme": {
    "slug": "twentytwentyfour",
    "location": "https://blog.example.com/wp-content/themes/twentytwentyfour/",
    "style_url": "https://blog.example.com/wp-content/themes/twentytwentyfour/style.css",
    "confidence": 64,
    "name": "Twenty Twenty-Four",
    "author": "the WordPress team",
    "version": {
      "number": "1.0",
      "confidence": 80,
      "candidates": [{ "number": "1.0", "confidence": 80 }],
      "evidence": [
        { "method": "style.css Version header", "mode": "aggressive", "url": "https://blog.example.com/wp-content/themes/twentytwentyfour/style.css", "value": "1.0", "confidence": 80 }
      ]
    },
    "evidence": [
      { "method": "Theme URLs in the homepage", "mode": "passive", "url": "https://blog.example.com/", "value": "twentytwentyfour", "confidence": 40 },
      { "method": "Theme URLs in the 404 page", "mode": "passive", "url": "https://blog.example.com/3f9c0a1b2c4d5e6f/", "value": "twentytwentyfour", "confidence": 40 }
    ],
    "last_updated": "2026-08-12",
    "warnings": [],
    "vulnerabilities": []
  },
  "themes": [],
  "plugins": [
    {
      "slug": "contact-form-7",
      "name": "Contact Form 7",
      "location": "https://blog.example.com/wp-content/plugins/contact-form-7/",
      "readme_url": "https://blog.example.com/wp-content/plugins/contact-form-7/readme.txt",
      "confidence": 100,
      "version": {
        "number": "5.3.1",
        "confidence": 92,
        "latest": "6.1",
        "outdated": true,
        "candidates": [{ "number": "5.3.1", "confidence": 92 }],
        "evidence": [
          { "method": "readme.txt Stable tag", "mode": "aggressive", "url": "https://blog.example.com/wp-content/plugins/contact-form-7/readme.txt", "value": "5.3.1", "confidence": 80 },
          { "method": "readme.txt changelog", "mode": "aggressive", "url": "https://blog.example.com/wp-content/plugins/contact-form-7/readme.txt", "value": "5.3.1", "confidence": 60 }
        ]
      },
      "evidence": [
        { "method": "readme.txt", "mode": "aggressive", "url": "https://blog.example.com/wp-content/plugins/contact-form-7/readme.txt", "confidence": 100 },
        { "method": "REST API namespace", "mode": "passive", "url": "https://blog.example.com/wp-json/", "value": "contact-form-7/v1", "confidence": 90 }
      ],
      "last_updated": "2026-09-30",
      "warnings": ["Directory listing is enabled: https://blog.example.com/wp-content/plugins/contact-form-7/ (9 entries)"],
      "vulnerabilities": [
        {
          "title": "Contact Form 7 <= 5.3.1 - Unrestricted File Upload",
          "verdict": "confirmed",
          "severity": "critical",
          "cvss": 10,
          "cve": ["CVE-2020-35489"],
          "affected_versions": ["<= 5.3.1"],
          "fixed_in": "5.3.2",
          "published": "2020-12-17",
          "sources": ["wordfence", "cve"],
          "references": ["https://www.wordfence.com/threat-intel/vulnerabilities/id/…"],
          "exploits": [
            { "source": "exploitdb", "url": "https://www.exploit-db.com/exploits/…", "title": "WordPress Plugin Contact Form 7 5.3.1 - Unrestricted File Upload", "verified": true },
            { "source": "github", "url": "https://github.com/…/CVE-2020-35489", "title": "…/CVE-2020-35489" }
          ]
        }
      ]
    }
  ],
  "js_libraries": [
    {
      "name": "jquery",
      "version": { "number": "3.5.1", "confidence": 80, "candidates": [{ "number": "3.5.1", "confidence": 80 }], "evidence": [] },
      "urls": ["https://blog.example.com/wp-includes/js/jquery/jquery.min.js?ver=3.5.1"],
      "vulnerabilities": []
    }
  ],
  "users": [
    { "id": 1, "username": "admin", "display_name": "Site Admin", "confidence": 100, "evidence": [] }
  ],
  "timthumbs": [],
  "media": [],
  "vulnerability_data": {
    "directory": "/home/user/.cache/cmsrecon",
    "sources": [
      { "name": "wordfence", "updated_at": "2026-10-20T08:00:00Z", "entries": 31245 },
      { "name": "cve", "updated_at": "2026-10-20T08:02:00Z", "entries": 18432 },
      { "name": "exploits", "updated_at": "2026-10-20T08:04:00Z", "entries": 38228 }
    ]
  },
  "vulnerability_counts": { "confirmed": 1, "likely": 0, "possible": 0 },
  "summary": {
    "vulnerabilities_checked": true,
    "risks": [
      {
        "severity": "critical", "kind": "vulnerability", "title": "Contact Form 7 <= 5.3.1 - Unrestricted File Upload",
        "component": "plugin contact-form-7 5.3.1", "verdict": "confirmed", "cve": ["CVE-2020-35489"], "public_exploit": true
      }
    ],
    "more_risks": 0
  },
  "scan_options": {
    "enumerate": "vp,vt,cb,dbe,bf,u", "detection_mode": "mixed", "plugins_detection": "passive", "themes_detection": "passive",
    "crawl_pages": 10, "threads": 5, "rate": 10, "aggressive": false, "offline": false, "timeout": "1m0s",
    "proxy": false, "http_auth": false, "wp_auth": false
  },
  "notices": [],
  "errors": [],
  "stats": {
    "requests": 41, "bytes_sent": 10240, "bytes_received": 352000, "elapsed_seconds": 3.912,
    "retries": 0, "blocked": 0, "failed_requests": 0, "not_found": 9, "slowdowns": 0, "pauses": 0
  }
}
```
