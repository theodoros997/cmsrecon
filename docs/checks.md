# Checks

Every check cmsrecon runs or plans to run, the WPScan finder it corresponds to, and the release it is planned for. This is the implementation checklist for v1; rows marked **built** are implemented.

**Modes** have the same meaning as WPScan's `--detection-mode`:

- **passive** only parses responses the scan fetches anyway (homepage, 404 page, the feeds the homepage links to, the REST API index the homepage's `Link` header points to).
- **aggressive** requests a specific path.
- **mixed** (the default) runs both.

Pre-flight always runs. In aggressive mode the passive checks are skipped, as in WPScan: no interesting headers, no versions from the homepage or its feeds, and no main theme (all of its signals are passive).

**Never in scope:** password guessing (`wp-login.php`, XML-RPC, `system.multicall`), username probing through login error messages, and exploitation of any kind.

**Confidence.** Each signal has a confidence from 0 to 100. Signals for the same thing are combined as independent probabilities, so 60% and 80% give 92%; repeats of the same signal count once.

## Order, pacing and noise

A firewall that starts dropping a client's requests usually does so after many guesses that answered 404. So the checks run in the order of what they cost and what they are worth, and a scan cut short keeps what the earlier parts found:

1. **What the site shows:** the version, the main theme, the plugins and themes the pages show with their readmes, the users, the libraries, and the findings at paths every WordPress has (`xmlrpc.php`, `robots.txt`, the login page).
2. **The guesses:** the findings at paths that only exist when something was left behind (`debug.log`, backups, exports, `.git`, `.env`), and the media.
3. **Brute force** of plugins and themes, when asked for.
4. **What the folders of the plugins and themes found expose,** and TimThumb.

**Pacing.** A scan sends at most 10 requests per second (`--rate`; a burst of 10 starts at once), on 5 connections. At the first rate limit (429), overload (502-504), firewall challenge, timeout or dropped connection it sends one request at a time, 0.5s apart, then 1s, 2s and 4s if the trouble goes on, and speeds up again after 20 good answers per step. After 4 bad answers in a row it pauses for 15s, after 8 for 30s, and after 12 it stops with status `blocked` (exit code 6). The report says when the scan slowed down or paused; nothing is skipped because of it.

**Likely names first.** A default scan tries the likeliest names of each kind of leftover (14 copies of `wp-config.php`, 21 database export paths, 10 backup folders); `--aggressive` tries all of them (38, 81 and 23). The report's last line counts the requests that answered "not found" (`not_found` in the JSON): the part of a scan a site's logs show as probing.

**`--aggressive`** is the most complete scan, whatever the number of requests: `-e vp,vt,cb,dbe,bf,tt,u1-25,m`, brute force of the plugins and themes with known vulnerabilities, the full lists of names, the rarer exposed files, every way to read a version (none is skipped once the version is settled), and 25 crawled pages. It is a preset: an option given with it wins. It is not `--detection-mode aggressive`, which keeps WPScan's meaning (the passive checks are skipped).

## Soft-404 handling

Catch-all sites, WAFs and "403 for everything" setups answer every path, so an aggressive check that only looks at the status code would report files that do not exist. Checks without a strong content signature therefore also ask whether the response is a "not found" in disguise. It is if:

- the status is 404 or 410, or
- it has the same status and a similar body (or the same redirect target) as a request for a random name in the same directory with the same extension (for example `/wp-content/<random>.log` for `/wp-content/debug.log`), or
- it is a 200 whose body is similar to the homepage.

Bodies are compared after removing the requested name from both of them (404 pages often echo it) and collapsing numbers and hex runs (nonces, timestamps); "similar" means a Dice coefficient of at least 0.9 over tags and lines. The random-path baselines are fetched once per directory and extension; one that fails or is refused is asked for again, up to three times, and without a baseline only a directory listing counts as proof. The random directory next to the homepage is also the 404 page that passive checks read.

**Refusals are not answers.** A 429, a 502, 503 or 504, a Cloudflare challenge (`cf-mitigated: challenge` or its challenge page) and the block pages of Wordfence, Sucuri, Imperva, F5, Akamai and ModSecurity say nothing about the path asked for, so no check counts them as found (or as absent: they are counted in the report's `blocked` figure and a notice). `GET` and `HEAD` requests that get a 429, a 502-504, a timeout or a dropped connection are sent again, twice at most (once for a timeout), after the `Retry-After` the server asks for (30 s at most) or a 1 s, then 2 s backoff; a refused connection, a DNS failure or a certificate error is not retried. When 25 answers in a row are network errors or site-wide refusals (rate limits, overloads, challenges, lockouts), the scan stops with the status `blocked` and exit code 6 instead of reporting "nothing found" for everything after that point; the steps that were cut short say so. A refused homepage stops the scan at pre-flight with the reason and what to do. Cookies the site sets are sent back, to in-scope hosts only, so cookie checks and sticky load balancers do not loop. An `Accept-Encoding` given with `-H` is ignored, so that bodies stay readable.

**Brute force** (plugin and theme lists, only with `--plugins-detection` or `--themes-detection` `mixed` or `aggressive`) sends `HEAD` requests, which download no body. A 404 or 410 means absent, and a status that differs from the random path's means present (compared with a `HEAD` for the random path as well as its `GET`, since some firewalls answer `HEAD` differently) (200, 403 and 401 for directories without an index, 500 for a theme's `index.php` failing outside WordPress). When the status is the same as the random path's, as on catch-all sites, only the bodies can tell, so that path is fetched with `GET` and compared as above. A redirect counts only when it stays on the same path (an added slash, another scheme). Servers that answer `HEAD` with 405 or 501 get `GET` requests for the rest of the scan. The requests run on `--threads` workers. When 20 or more paths and over 30% of a list come back present, which no real site has, the site is answering made-up paths, so those results are dropped (directory listings are kept) and a notice says so.

## Pre-flight

| Check | How | Release |
|---|---|---|
| Reachability | Stop on connection failure, 401 (suggest `--http-auth`), 407, and 403 unless `--force` | v1 **built** |
| Redirects | Follow a homepage redirect whose destination host is in scope: the target host (any path, port or scheme, so http↔https too) or a `--scope` domain (`*.example.com` for subdomains), as WPScan does. A redirect to any other host stops the scan with a hint to use `--follow-redirect` or `--scope <host>`; with `--follow-redirect` it is followed and the host joins the scope. Loops and chains over 10 stop. Each redirect is reported with why it was or was not followed | v1 **built** |
| WordPress detection | In-scope `wp-content` / `wp-includes` URLs in the homepage or 404 page, meta generator, `/wp-json/` `Link` header, `X-Pingback` header. Outside passive mode, `/wp-login.php` with the login form as a fallback. Stop unless `--force` | v1 **built** |
| Kentico detection | Only when the homepage and the 404 page show no WordPress. See [Kentico](#kentico) | v1 **built** |
| Hosted on WordPress.com | A `*.wordpress.com` host, the `WordPress.com` meta generator, or, when the site serves no wp-content of its own, assets from `s<N>.wp.com` / `*.files.wordpress.com` (Jetpack sites load from wp.com too but have their own wp-content). Stop, even with `--force`: the platform, not the client, runs the infrastructure | v1 **built** |
| Unfinished install | Homepage redirects to `/wp-admin/install.php` (installer) or `/wp-admin/setup-config.php` (no `wp-config.php`): critical finding `unfinished-install`, and the scan stops | v1 **built** |
| Web server | `Server` header selects Apache, Nginx (also OpenResty, Tengine) or IIS directory-listing signatures; any other value tries all of them | v1 **built** |
| Content directory and WordPress directory | The wp-content URL from page URLs, including a renamed one (e.g. Bedrock's `/app/`); `<base>/wp-content/` when none is seen. WordPress's own directory comes from the `/wp-includes/` URLs: the site root on most sites, `/wp/` on Bedrock and on sites that give WordPress its own directory. Checks for core files (`readme.html`, `xmlrpc.php`, `wp-login.php`, `wp-cron.php`, `wp-signup.php`, `version.php`, the full path disclosure files, the file hashes) use it, and config backups are looked for in both directories. Aggressive checks under wp-content use it. `--wp-content-dir` and `--wp-plugins-dir` override it when detection gets it wrong (a path relative to the target, or a URL, whose host joins the scope), as WPScan's options of the same names | v1 **built** |
| SAML / SSO login | Interactive browser login, then reuse the session cookies | later |

## Interesting findings

The ID is the `id` field of the [JSON report](json-report.md#finding). Paths under `/wp-content/` use the detected content directory; the others are relative to the scanned URL, except `robots.txt`, which is read from the host root.

| Check | ID | Request or signal | Severity | Mode | WPScan finder | Release |
|---|---|---|---|---|---|---|
| Interesting headers | `headers` | Homepage headers other than standard and security ones, such as `Server`, `X-Powered-By`, `Via` | info | passive | Headers | v1 **built** |
| robots.txt | `robots-txt` | `/robots.txt` with robots directives; lists `Allow`, `Disallow` and `Sitemap` entries except WordPress's own `/wp-admin/` rules | info | aggressive | RobotsTxt | v1 **built** |
| XML-RPC | `xmlrpc` | `X-Pingback` header, `<link rel="pingback">` (passive, 60%), "accepts POST requests only" from `/xmlrpc.php` (100%). **Improved:** a read-only `system.listMethods` call reports how many methods are exposed and whether `pingback.ping` and `system.multicall` are among them | info, low if either is exposed | mixed | XMLRPC | v1 **built** |
| readme | `readme` | `/readme.html` and its localized copies (`olvasdel.html`, `lisenssi.html`, `liesmich.html`): 200, mentions WordPress, not a soft-404 | info | aggressive | Readme | v1 **built** |
| Debug log | `debug-log` | `/wp-content/debug.log` whose first 64 KB contain a PHP log line (`[date] PHP …`) or `WordPress database error` | high | aggressive | DebugLog | v1 **built** |
| Full path disclosure | `full-path-disclosure` | A PHP error naming a `.php` path (any status, needs `display_errors`) from the first of `/wp-includes/rss.php`, `/wp-includes/template-loader.php`, `/wp-admin/includes/admin.php`, `/wp-includes/rss-functions.php` and `/wp-content/plugins/hello.php` that leaks one. **Changed:** WPScan only requests `rss-functions.php`, which exits early since WordPress added an `ABSPATH` check to it, so it misses on modern releases | low | aggressive | FullPathDisclosure | v1 **built** |
| Backup DB folder | `backup-db` | `/wp-content/backup-db/` answering 200 (70%) or 403 (60%), not a soft-404; 100% with directory listing | medium, high with a listing | aggressive | BackupDB | v1 **built** |
| Duplicator installer log | `duplicator-installer-log` | `/installer-log.txt` with a Duplicator log header in its first 16 KB | medium | aggressive | DuplicatorInstallerLog | v1 **built** |
| Multisite | `multisite` | `/wp-signup.php` returns 200 with the signup form (not a soft-404) or redirects to a `wp-signup.php` (a sub-site sends it to the main site). A single site redirects to `wp-login.php?action=register` instead | info | aggressive | Multisite | v1 **built** |
| Must-use plugins | `mu-plugins` | `wp-content/mu-plugins/` in page URLs (passive, 80%), then `/wp-content/mu-plugins/` answering 200 or 403, not a soft-404 (70%; 100% with directory listing) | info, low with a listing | mixed | MuPlugins | v1 **built** |
| Open registration | `registration` | `/wp-login.php?action=register` shows the registration form, following up to 3 in-scope redirects (a network sends it to `wp-signup.php`, whose signup form also counts) | low | aggressive | Registration | v1 **built** |
| Uploads listing | `upload-directory-listing` | Directory listing on `/wp-content/uploads/`; lists up to 20 entries | medium | aggressive | UploadDirectoryListing | v1 **built** |
| TMM DB Migrate export | `tmm-db-migrate` | `/wp-content/uploads/tmm_db_migrate/tmm_db_migrate.zip` starting with a zip signature, or served as a zip and not HTML. Reports what was seen (size, `Content-Type`), not what the archive holds: only its first 512 bytes are read | high; low for an empty archive (22 bytes or less) | aggressive | TmmDbMigrate | v1 **built** |
| SQL dump in uploads | `upload-sql-dump` | `/wp-content/uploads/dump.sql` (requested with `Range: bytes=0-3071`) whose first 3 KB contain SQL: a dump header, `CREATE TABLE`, `INSERT INTO`, … | high | aggressive | UploadSQLDump | v1 **built** |
| Emergency password reset script | `emergency-password-reset` | `/emergency.php`: 200, not a soft-404 (60%; 100% if it mentions the reset form) | high | aggressive | EmergencyPwdResetScript | v1 **built** |
| WP-Cron | `wp-cron` | `/wp-cron.php`: 200, not a soft-404 | info | aggressive | WPCron | v1 **built** |
| PHP not executed | `php-disabled` | `/wp-includes/version.php` served as source (`<?php` and `$wp_version`); the version also feeds core version detection | high | aggressive | PHPDisabled | v1 **built** |
| Fantastico file list | `fantastico-fileslist` | `/fantastico_fileslist.txt` served as `text/plain`, not empty, not a soft-404 | medium | aggressive | FantasticoFileslist | v1 **built** |
| Search Replace DB script | `search-replace-db2` | `/searchreplacedb2.php`: 200, not a soft-404 (60%; 100% if it names the tool) | high | aggressive | SearchReplaceDB2 | v1 **built** |
| Missing security headers | `security-headers` | The homepage's answer lacks `Strict-Transport-Security` (HTTPS only), `X-Frame-Options` (or a CSP `frame-ancestors`), `X-Content-Type-Options`, `Content-Security-Policy` or `Referrer-Policy`; one finding lists those missing and what each protects against. No request | info | passive | none | v1 **built** |
| PHP end of life | `php-end-of-life` | `X-Powered-By: PHP/x.y` names a branch whose security support has ended (dates from php.net); says that some systems backport fixes. No request | medium | passive | none | v1 **built** |
| Displayed PHP errors | `displayed-errors` | A PHP error in PHP's own HTML format (`<b>Warning</b>: … in <b>/path</b> on line <b>N</b>`) or a WordPress database error printed in a page the scan read; escaped text in a tutorial does not match. No request | medium | mixed | none | v1 **built** |
| Git repository | `git-repository` | `/.git/HEAD` holding a ref or a commit hash; reports the branch | high | aggressive | none | v1 **built** |
| Environment file | `env-file` | `/.env` with at least two `NAME=` lines and no HTML; lists the names, never the values | high, critical when a name looks like a secret | aggressive | none | v1 **built** |
| phpinfo() page | `phpinfo` | `/phpinfo.php` or `/info.php` with the phpinfo title or header | medium | aggressive | none | v1 **built** |
| PHP error log | `php-error-log` | `/error_log` with PHP log lines | medium | aggressive | none | v1 **built** |
| Database repair page | `db-repair-page` | `/wp-admin/maint/repair.php` offering the repair button: `WP_ALLOW_REPAIR` is on and the page needs no login | medium | aggressive | none | v1 **built** |
| Rarer exposed files (`--aggressive` only) | `svn-repository`, `ds-store`, `htpasswd`, `adminer`, `deploy-config`, `site-archive` | `/.svn/wc.db` or `/.svn/entries`; `/.DS_Store`; `/.htpasswd` (counts the accounts, never shows a hash); `/adminer.php`; an editor's upload settings (`/.vscode/sftp.json`, `/sftp-config.json`, `/.ftpconfig`: lists the keys, never the values); an archive of the site in its root (`backup`, `wordpress`, `site`, `www`, `public_html`, `html`, `web`, `wp` as `.zip` or `.tar.gz`; only the first KB is requested) | high; low for `.DS_Store`; medium for Adminer | aggressive | none | v1 **built** |

## WordPress core version

Every signal is reported with the version it saw and its confidence. Signals that agree are combined; the version with the highest combined confidence wins, and below 40% the version is reported as unknown, as in WPScan. Conflicting candidates are listed in the report.

| Signal | Confidence | Mode | Release |
|---|---|---|---|
| `<generator>` in the RSS, Atom and RDF feeds: the feeds the homepage links to (passive), then `/feed/`, `/feed/atom/`, `/feed/rdf/`, and `/?feed=rss2` when `/feed/` fails (aggressive) | 80% | mixed | v1 **built** |
| Meta generator tag `WordPress X.Y.Z` | 60% | passive | v1 **built** |
| `?ver=` on core scripts and styles under `wp-includes` and `wp-admin/css`, ignoring bundled libraries (jQuery, TinyMCE, `dist/vendor`, …), on the homepage, the 404 page and the crawled pages (the login page among them), and Jetpack's Site Accelerator URLs (`c0.wp.com/c/6.4.2/wp-includes/…`); the more core assets agree, the higher the confidence | 30% for one asset, +10% per extra asset, at most 60% | mixed | v1 **built** |
| `?ver=` on `wp-admin/load-styles.php` or `load-scripts.php`, which the login page loads and WordPress always gives its own version | 60% | aggressive | v1 **built** |
| `?ver=` on the emoji script in the page's emoji settings (`wp-emoji-release.min.js`), which WordPress always gives its own version | 60% | passive | v1 **built** |
| Version in `/readme.html` (only old releases print it) | 70% | aggressive | v1 **built** |
| The generator comment of `/wp-links-opml.php`, which WordPress still serves and which themes and plugins that hide the version often forget | 80% | aggressive | v1 **built** |
| `?ver=` on the stylesheets of `/wp-admin/install.php`: on an installed site the page only says so, but WordPress builds it without loading plugins or the theme, so nothing can strip the version from its links. Only counted when the page links its own `install.css` and every link agrees | 80% | aggressive | v1 **built** |
| `$wp_version` in `/wp-includes/version.php` served as source | 100% | aggressive | v1 **built** |
| MD5 hashes of core scripts and stylesheets (when they match only the newest release the checksums know, 60%, since a later release that changed no static file looks the same; nothing when the pages name a release newer than the checksums, and a notice when the checksums are older than the latest release) (`wp-includes`, `wp-admin`, plus `readme.html` and `license.txt`), compared with WordPress.org's checksums of every release since 3.0, which `cmsrecon update` downloads (`corehashes`). Each file is picked to split the versions still possible best, preferring small files outside `wp-admin`; at most 6 files, and it gives up after 3 in a row that are missing, blocked or modified (a CDN that minifies). A file whose hash matches no remaining version changes nothing | 100% when one release is left. When 2 to 4 are left (security releases often change no static file), 90% for the one the other signals found if it is among them, otherwise 50% each. More than 4: nothing | aggressive | v1 **built** |

The aggressive signals are tried from the cheapest to the dearest: the feed, the pages already crawled, `readme.html`, `wp-links-opml.php`, the install page, `version.php`, the other feeds, then the file hashes. The scan stops at the first that **settles** the version: one number at 90% or more (two independent signals that agree reach it) and no other number at 40% or more. A site that shows its version in its feed costs one request; only a site that hides it everywhere gets the file hashes. `--aggressive` tries them all.

## Discovery

Plugins and themes are found from what the site shows before anything is guessed, as WPScan does by default (`--plugins-detection passive`), but from more of the site. Every check below reads:

- **The homepage and the 404 page** (passive).
- **Crawled pages** (aggressive, skipped in passive mode and with `--crawl 0`). These are up to `--crawl` pages (default 10), plus the login page when it shows the login form. The pages come from the sitemap index (from `robots.txt`, then `/wp-sitemap.xml`, then `/sitemap_index.xml`): the first page of each of up to three sitemaps, pages first, then posts, then products, then other post types; taxonomy and user sitemaps are skipped. Then come the homepage's links, the first one of each first path segment, so the navigation's pages come first and each section is read once. Only in-scope pages under the scanned path are read. Admin, API, feed, comment and file URLs are skipped, and so are links with a query string other than `?p=` and `?page_id=`, so that nothing with side effects (add to cart, log out) is followed. The sitemap index itself is read too: Yoast SEO's links its stylesheet from the plugin's folder, and Rank Math and All in One SEO sign it.

Different templates load different plugins (a shop page the cart and payment plugins, a contact page the form plugin, a post the comment plugins, the login page the security and captcha plugins), so a few pages cover far more than the homepage. Plugin, theme, JavaScript library and author link signals from crawled pages are reported as aggressive evidence.

## Themes

| Check | How | Mode | Release |
|---|---|---|---|
| Main theme | Signals from the homepage and the 404 page: the `wp-child-theme-<slug>` or `wp-theme-<slug>` body class (100%), the last theme `style.css` link on the page (70%; a child theme's stylesheet is enqueued after its parent's), the theme with the most URLs (40%; other themes seen get 10%), the WooFramework meta generator (80%). Outside passive mode, a runner-up whose `style.css` names the leader in `Template:` is the child theme and becomes the main theme | passive | v1 **built** |
| Theme version | `Version:` header in the theme's `style.css` (80%, aggressive), plus the theme's name, URI and author. `?ver=` on the theme's `style.css` link (50%, passive), ignored when it equals a WordPress core version candidate, which is what WordPress adds when a theme enqueues its stylesheet without a version. The parent theme comes from the `Template:` header or the `wp-theme-<slug>` body class and gets the same version signals | mixed | v1 **built** |
| Theme discovery | Themes other than the main one and its parent: theme URLs in the [discovery](#discovery) pages (80%) and the `/wp-content/themes/` directory listing (100%). With `--themes-detection mixed` or `aggressive`, `/wp-content/themes/<slug>/` is also brute-forced for the vulnerable, popular or all lists (`-e vt`, `t`, `at`); `--themes-list` brute-forces only the themes it names instead. Each theme's `style.css` gives its name and version (a `Theme Name` header adds 100%). Outside passive mode, a theme known only from links whose `style.css` gives no name is dropped: the links point to a theme removed since | mixed | v1 **built** |
| Outdated themes | The latest version from the WordPress.org data `cmsrecon update` downloads | n/a | v1 **built** |
| Folder checks | As for [plugins](#plugins): last updated, abandoned, directory listing, `error_log` | mixed | v1 **built** |

## Plugins

| Check | How | Mode | WPScan finder | Release |
|---|---|---|---|---|
| Page URLs | `/wp-content/plugins/<slug>/` (or the renamed plugins directory) in the URLs of the [discovery](#discovery) pages: the homepage, the 404 page and the crawled pages, 80% each. URLs on a CDN alias of the site (`cdn.`, `static.`, `www.`, … of the same domain), Jetpack's image CDN (`i0.wp.com/<host>/…`), CDNs that mirror the site's `/wp-content/` paths (BunnyCDN, CloudFront, KeyCDN, StackPath, CDN77, Azure, Akamai, Fastly, RocketCDN, NitroPack, QUIC.cloud, …) and Jetpack's Site Accelerator (`c0.wp.com/p/<slug>/<version>/…`, which gives the version as `?ver=`) count too; they are read, never requested. The main theme and the content directory are found from the same URLs. In aggressive mode, up to 3 combined files of caching plugins (Autoptimize, WP Rocket, LiteSpeed, WP Fastest Cache, W3 Total Cache, Breeze, SiteGround, Hummingbird) are read for the plugin and theme folders their `url()` references and source comments name: combining removes those folders from the pages | passive | UrlsInHomepage, UrlsIn404Page | v1 **built** |
| REST namespaces | The namespaces in the REST API index: 80 known ones map to their plugin (`yoast/v1` is Yoast SEO, `wc/store/v1` WooCommerce, `tribe/tickets/v1` Event Tickets; 90%). An unknown namespace whose first segment is a known plugin slug counts at 60% | passive | none (new) | v1 **built** |
| Signatures | 160 signatures for 130 plugins: HTML comments (Yoast SEO, All in One SEO, MonsterInsights, LiteSpeed Cache, …), meta generators (Elementor, WooCommerce, Slider Revolution, WPML, …), JavaScript configuration objects, CSS classes specific to one plugin, response headers (`X-Powered-By: W3 Total Cache/…`, `X-LiteSpeed-Tag`, …), and the folders caching and builder plugins write to (`cache/autoptimize/`, `uploads/elementor/`, …). Signatures that print a version give it at 80%. A meta generator of the form `<known slug> <version>` (the Performance team plugins) counts at 60%. WPScan keeps its signatures in its licensed `dynamic_finders.yml`; these are cmsrecon's own | passive | Comment, HeaderPattern, Xpath, BodyPattern, JavascriptVar | v1 **built** |
| Sitemap post types | Post types and taxonomies only one plugin registers, as the sitemap index lists them: `product` is WooCommerce, `tribe_events` The Events Calendar, `job_listing` WP Job Manager, … (80%). Generic names such as `event` or `portfolio` are ignored | aggressive | none (new) | v1 **built** |
| Directory listing | `/wp-content/plugins/` with directory listing names every plugin installed, inactive ones included (100%). One request | aggressive | none (new) | v1 **built** |
| Named list | `--plugins-list` (a comma-separated list or a file, one slug per line, `#` comments): `/wp-content/plugins/<slug>/` for exactly those plugins, instead of an `-e` list and whatever `--plugins-detection` says. Slugs are checked to be slugs, so a list cannot reach outside the plugins folder | aggressive | `--plugins-list` | v1 **built** |
| Brute force | Only with `--plugins-detection mixed` or `aggressive` (the default, `passive`, never brute-forces, as in WPScan): `/wp-content/plugins/<slug>/` for the vulnerable, popular or all lists (`-e vp`, `p`, `ap`), one request each; see [brute force](#soft-404-handling). Found with a listing 100%, a 200 80%, a 401 or 403 70%, another status 60%. The only way to find inactive plugins on a server without listings | aggressive | KnownLocations | v1 **built** |
| Readme | `readme.txt` (with `--aggressive` also `README.txt` and `readme.md`): a readme proves the plugin is there (100%) and gives its name | aggressive | Readme | v1 **built** |
| Version in script data | WordPress prints an enqueued script as `<script id="HANDLE-js" src="…/plugins/SLUG/…">` and the data the plugin passes to it as `<script id="HANDLE-js-extra">var x = {…};</script>` (also `-js-before`, `-js-after`). A top-level `version`, `ver`, `plugin_version` or `pluginVersion` in the data of a script from the plugin's folder is the plugin's own (60%), unless it equals a WordPress version candidate. No request | passive | none (new) | v1 **built** |
| File hashes | For a plugin WordPress.org hosts whose version is not settled: the MD5 of the plugin's files the pages load (then of up to 4 more files, each chosen to tell the most releases apart) against the checksums WordPress.org publishes for every release (`downloads.wordpress.org/plugin-checksums`). The checksums of the newest releases are asked first, then of the neighbours of those that match, until the releases around the match differ (40 releases at most). One release left: 95%. A few (a release that changed no script or stylesheet looks like the one before): 85% for the one other signals found, else 50% each. Only the plugin's slug is sent to WordPress.org; answers are cached in the data directory; `--offline` and passive mode skip it, and a failure is one notice | aggressive | partly (WPScan has fingerprints for some plugins in its own data) | v1 **built** |
| Translation template | `languages/<slug>.pot` (with `--aggressive` also `lang/` and `i18n/languages/`): the `Project-Id-Version: Name 1.2.3` header, which developers do not always refresh (50%) | aggressive | partly | v1 **built** |
| package.json | With `--aggressive` only: the `version` of the plugin's `package.json`, unless it is the untouched `1.0.0` (50%) | aggressive | none | v1 **built** |
| Bundled files | A banner at the top of one of the plugin's files that names another product (`/*! elementor - v3.18.0 - 20-12-2023 */` in TheGem's copy of an Elementor stylesheet) is reported as a bundled file. It is never taken for the plugin's version, nor for that product's version on the site: it only says that this copy of the plugin was released on or after the banner's date | aggressive | none | v1 **built** |
| Order | The ways to read a version are tried from the cheapest to the dearest (readme, `changelog.txt`, file banner, file hashes, translation template) and the scan stops at the first that settles it (80% or more). A `readme.txt` answered with 403 skips `changelog.txt`: the server refuses text files there. `--aggressive` tries them all | aggressive | none | v1 **built** |
| Verification | What a page shows can outlive the plugin: links in old posts to a plugin removed since, or template placeholders (`${slug}`, `%s`, `{{name}}`) around a plugin path in JavaScript. A name is only a plugin if it is a valid slug. Outside passive mode, a plugin known only from links is checked by a `HEAD` request to one of the linked files and dropped on a 404 or 410; a plugin known only from a hint (a REST namespace guess or a generic generator tag) is kept only if its folder or readme answers. `location` is only reported when the site linked to the folder or it answered | aggressive | none (new) | v1 **built** |
| Version evidence | The readme's `Stable tag` (80%, ignored when it is `trunk`) and the highest version in its changelog section (60%; some changelogs list the oldest release first); without either, `changelog.txt`, `CHANGELOG.md` or `CHANGELOG.txt` (60%; `= 1.2 =`, `## [1.2]`, `**1.2**` and dated "2023-11-02 - version 1.2" entries), then the banner comment at the top of up to two of the plugin's own scripts or stylesheets the pages load, when it names the plugin (`/*! elementor - v3.5.0 */`; 50%; libraries bundled in the plugin are skipped). `?ver=` on the plugin's assets: 40% for one asset, 50% for two, 60% for three or more, ignoring values equal to a core version candidate, values three plugins or more share (the WordPress version or a cache buster), files in a sub-folder named after another plugin on the site (`thegem-elements-elementor/inc/elementor/…`: an integration, which plugins load with the other plugin's version, here Elementor's), and bundled libraries (`/vendor/`, `/lib/`, files recognized as JavaScript libraries). A theme's `?ver=` only counts when it has a dot, not a timestamp. Signature versions (80%) | mixed | Readme, dynamic finders | v1 **built** (improved) |
| Outdated | The latest version from the WordPress.org data `cmsrecon update` downloads (the 2,000 most installed plugins) | n/a | partly | v1 **built** |
| Last updated, abandoned | When WordPress.org last saw an update, from the same data; a warning when it is more than two years before the scan | n/a | Last Updated | v1 **built** |
| Folder checks | For each plugin with a known location: a directory listing on its folder, and `<folder>error_log` whose first 64 KB contain a PHP log line (some hosts write a PHP `error_log` next to the failing script). Warnings on the plugin, two requests each | aggressive | per-item listing and error log | v1 **built** |
| Closed plugins | Plugins removed from WordPress.org | n/a | partly | v1.1 |
| Hash fingerprinting | Hashes of each release's static JS and CSS from WordPress.org SVN tags, giving an exact version or a narrow range | aggressive | none (new) | v1.1 |

The brute-force lists come from `cmsrecon update`: the vulnerable list is every slug in the vulnerability data (slugs the CVE List only gives as product names are matched but not brute-forced), the popular list the 2,000 most installed WordPress.org plugins, the full list every slug in the WordPress.org SVN. Premium plugins that WordPress.org does not list (Elementor Pro, WPBakery, Slider Revolution, LayerSlider, Gravity Forms, WP Rocket, …) are always added to the popular list. Before the first update, cmsrecon uses its built-in list of 760 popular and 98 premium plugins for every list, and the report says so. The same applies to themes (218 popular and 44 premium built in; 500 popular after an update).

## Other enumerations

These are reported as [interesting findings](json-report.md#finding).

| Flag | ID | What | Severity | Release |
|---|---|---|---|---|
| `cb` | `config-backup` | 38 names of `wp-config.php` copies left by editors, admins and deployment tools (`.bak`, `.old`, `.save`, `.swp`, `~`, `#wp-config.php#`, …), from our own list. A copy counts when it defines two or more of the WordPress constants (`DB_NAME`, `DB_PASSWORD`, `AUTH_KEY`, …), or one plus `$table_prefix`, and is not an HTML page (a catch-all page or a tutorial showing `define()` calls). The report names the constants, never their values | critical with `DB_PASSWORD`, high otherwise | v1 **built** |
| `dbe` | `db-export` | About 70 paths: `<host>.sql`, `<domain>.sql`, `wordpress.sql`, `backup.sql`, `dump.sql`, `db.sql`, … with `.sql.gz`, plus `.zip` and `.tar.gz` for the host-based names, at the site root, in wp-content and in `backup/` folders, from our own list. Only the first 3 KB are requested (`Range`). SQL statements outside an HTML page, or an archive's magic bytes (contents not inspected) | high for SQL, medium for an archive | v1 **built** |
| `bf` | `backup-folder` | 23 folders backup plugins write to (UpdraftPlus `updraft/`, All-in-One WP Migration `ai1wm-backups/`, Duplicator `backups-dup-lite/`, WPvivid, BackupBuddy, …), reported only with directory listing, which shows the backups can be downloaded. `backup-db/` has its own finding | high; low for an empty listing | v1 **built** |
| `m[RANGE]` | | Uploaded files. First the REST API, `/wp/v2/media?per_page=100`, up to 1,000 files (ID, file URL, attachment page, MIME type, title). Only when it is closed, `/?attachment_id=N` for each ID of the range (default 1-100, as WPScan): a redirect to the file (attachment pages are off by default since WordPress 6.4) or to the attachment page, or the attachment page itself with its `attachmentid-N` body class, from which the file's link is read. The report lists documents and archives first. Not in the default `-e` | info | v1 **built** |
| `tt` | | TimThumb, the image script themes and plugins bundled until 2014: 18 paths (`timthumb.php`, `thumb.php`, `lib/`, `inc/`, `includes/`, `scripts/`, `functions/`, …, cmsrecon's own list) in the folder of each theme and plugin found, plus the site root and wp-content. Only TimThumb's own error page counts ("A TimThumb error has occured", "TimThumb version : 2.8.13"), so a catch-all site reports nothing. Versions before 2.0 are vulnerable to CVE-2011-4106 (remote code execution, confirmed); 2.0 to 2.8.13 to CVE-2014-4663 (command execution through WebShot, likely: WebShot is off by default). Not in the default `-e` | critical, high | v1 **built** |

## Users (`-e u`)

A user's username is the login slug (`user_nicename`) WordPress puts in author URLs, which is usually the login name. Display names are reported as display names, never as usernames: they are attached to the account they belong to when another finder links them (the REST API, oEmbed or an author archive title), and listed as "display name only" otherwise. Sightings are merged by ID, then username, then display name.

| Check | How | Mode | Release |
|---|---|---|---|
| Author links | `/author/<username>/` links on the homepage and the 404 page (80%) | passive | v1 **built** |
| REST API | `/wp/v2/users?per_page=100`, up to 10 pages (`X-WP-TotalPages`), at the REST root the homepage links to, `/wp-json/` or `?rest_route=` when pretty permalinks are off; when the `/wp-json/` route is refused (a firewall rule on the path), `?rest_route=` too; when both are closed, the authors embedded in `/wp/v2/posts?_embed=author`: ID, username and display name (100%) | aggressive | v1 **built** |
| oEmbed | `author_name` and `author_url` from the homepage's oEmbed data, which exists when the homepage is a post or a page (100%) | aggressive | v1 **built** |
| Feeds | `dc:creator` in the feeds the homepage links to (passive) and `/feed/` (aggressive): display names (60%) | mixed | v1 **built** |
| Sitemaps | The author and user sitemaps the sitemap index lists, plus `/wp-sitemap-users-1.xml` and Yoast's `/author-sitemap.xml` (100%) | aggressive | v1 **built** |
| Feeds | Comments feeds are skipped: they name the people who commented, not users | | v1 **built** |
| Author IDs | `/?author=N` for N in the range (default 1-10): the redirect to `/author/<username>/` (100%), or, without pretty permalinks, the archive's `author-<username> author-<N>` body class and the display name from its title (90%) | aggressive | v1 **built** |
| Login error messages | Not implemented: it submits a login attempt per username and can lock accounts | never | never |

## Authenticated inventory (`--wp-auth`)

With an administrator's Application Password, cmsrecon reads `/wp/v2/plugins` (WordPress 5.5+) and `/wp/v2/themes` (5.7+) from the REST API to get the exact slugs, versions, active and inactive plugins, and the active theme and its parent (100%). This replaces plugin and theme enumeration, in every detection mode. When the credentials are rejected or the endpoints are missing, a notice says why and the scan enumerates as usual. The Application Password is sent as HTTP Basic authentication on those two requests only, so it cannot be combined with `--http-auth` on a site that also needs that. Release: v1 **built**.

## JavaScript libraries

| Check | How | Mode | Release |
|---|---|---|---|
| Script URLs | Each file is its own copy: a plugin's `jquery-1.8.3.min.js` is reported apart from core's jQuery 3.7.1, copies of the same version are merged, and the copies WordPress ships in `wp-includes` are marked as such (they are updated with WordPress). The scripts and stylesheets the homepage and the 404 page load, including CDN URLs: the version in the path or file name (`/ajax/libs/jquery/3.4.1/`, `jquery-1.12.4.min.js`, `bootstrap@4.3.1`; 80%), or `?ver=` on a file named like the library: 80% for the copies WordPress bundles in `wp-includes/js/`, where `?ver=` is the library's version, 30% elsewhere, where it is often the plugin's or theme's version | passive | v1 **built** |
| Version banners | Up to 30 in-scope scripts are downloaded and searched for version banners (`/*! jQuery v3.6.0`, `* Bootstrap v4.1.3`; 100%) | aggressive | v1 **built** |

67 libraries are recognized without any data (jQuery, jQuery UI, jQuery Migrate, Bootstrap, Lodash, Underscore, Backbone, Moment, React, Vue, AngularJS, TinyMCE, Select2, Swiper, Slick, Owl Carousel, Magnific Popup, Font Awesome, …). The retire.js repository adds its own patterns and the vulnerabilities; its JavaScript regular expressions are converted for Go, and the few that need backreferences or lookarounds are skipped. A library's vulnerabilities are only matched when its version is known.

## Vulnerabilities

`cmsrecon update` downloads everything below into `--data-dir`. During a scan, cmsrecon only contacts the target.

| Source | Use | Release |
|---|---|---|
| Wordfence Intelligence v3 feed | Primary database: the full JSON feed, downloaded with a free API key and read record by record. Informational records are skipped | v1 **built** |
| CVE List V5 | Cross-check, and the only source without a Wordfence key. The daily release archive is read record by record and only WordPress and Kentico records are kept. The slug comes from the record's package name (Patchstack), then from wordpress.org, Trac, SVN, Patchstack, WPScan and Wordfence reference URLs, then from MITRE's "the `<slug>` (aka …) plugin" wording, then from the product name; version ranges from the `affected` entries, including GitHub's `< 5.8.3` expressions and WPScan's repeated bounds, and from the description ("before 5.3.2", "up to, and including, 1.2", "5.6.1 and lower") when there are none | v1 **built** |
| WordPress.org API | The latest WordPress release, the 2,000 most installed plugins and 500 most popular themes with their latest versions, and every plugin and theme slug from SVN | v1 **built** |
| retire.js repository | Vulnerable JavaScript libraries | v1 **built** |

Vulnerabilities from the two sources are merged by CVE: a CVE List record whose CVE Wordfence already has becomes a cross-check of the Wordfence entry, under Wordfence's slug. Version ranges are compared with PHP's `version_compare` order (`dev` < `alpha` < `beta` < `RC` < release < `patch`); missing parts count as zero, so 6.4 equals 6.4.0.

Each match gets a verdict:

- **confirmed:** the detected version is inside the primary source's affected range, was detected with at least 70% confidence, no other candidate version with 40% or more is outside the range, and the sources agree;
- **likely:** inside the range, but one of those conditions fails; the note says which;
- **possible:** the version is unknown, or only the secondary source says it is affected.

**What the attack needs.** Each vulnerability says whether it needs an account, and of which role, as Wordfence's titles do: "no account needed", "needs a Contributor account or higher", "needs an Administrator account". It is read from the advisory's title (`Unauthenticated`, `Authenticated (Contributor+)`), then from the CVSS vector (`PR:N`, `PR:L`, `PR:H`, or `Au` in CVSS 2), which also says when a victim has to act (`UI:R`; CSRF and reflected XSS always do). When a vulnerability needs a Subscriber account and the scan found registration open, it says that anyone can get that account. The summary lists, within a severity, what anyone can reach first. A plugin's possible vulnerabilities are counted with how many need no account. Nothing is tested: no account is created and no login is tried.

A **likely** match on a version detected with less than 70% confidence says so in its note, with the version and its confidence. The CLI, HTML and Markdown reports show, for each plugin and theme, the strongest sign it was found by (for a file a page loads, that file's URL and the page) and where its version came from, flagged as weak below 50%, so that both can be checked by hand; the plugin's folder is only shown with `-v`, since most servers answer 404 or 403 for it.

A slug guessed from a product name (the CVE List record names no slug) is at most **likely**, with a note: another plugin may have that slug. WordPress backports security fixes to older branches, which the CVE List often leaves out ("< 5.8.3" with 5.8.3 as the only fix): for a core vulnerability only the CVE List has, a fixed release on the detected version's own branch at or below it drops the match, and a first fix on a newer branch makes it **possible**, with a note. Core's possible vulnerabilities are summed up like a plugin's.

Advisories from the two sources are merged by CVE and slug: a CVE List record goes to the Wordfence advisory with the same CVE and slug, or, when Wordfence names a single plugin for that CVE, to it even under another slug. When Wordfence names several plugins for the CVE (a free and a pro edition) and none has the record's slug, the record is dropped rather than attached to the wrong one. A CVE List record about several products gives each product whose name is a referenced slug its own ranges, and Patchstack's older links to theme vulnerabilities are read as themes.

With an unknown version, an advisory with no lower bound that reaches the latest release (or has no fix at all) affects every version, whatever is installed: it is **likely**, with a note. The other possible matches are summed up in one line per plugin or theme (how many, how many are critical or high, the version that fixes all of them) and counted; `--possible` lists them. A plugin of unknown version can otherwise list dozens of them, which buries the ones that matter.

### Public exploits

`cmsrecon update` (`exploits`) indexes the public exploits and proofs of concept of every CVE, and each vulnerability lists those of its CVEs, most trustworthy first:

| Source | What | Trust |
|---|---|---|
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) `db/modules_metadata_base.json` | Exploit and auxiliary modules that name the CVE, with the module to `use` | Reviewed by the Metasploit team |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb) `files_exploits.csv` | Exploits that name the CVE, with Exploit-DB's "verified" mark | Verified ones were tested by Exploit-DB |
| [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) `cves.json` | Detection templates, to confirm the vulnerability with `nuclei -id CVE-…` | Reviewed by ProjectDiscovery |
| Advisory references | Exploit-DB and Packet Storm links among the vulnerability's references | As the source |
| Exploit-DB entries without a CVE | About 870 WordPress plugin and theme exploits (two thirds of Exploit-DB's WordPress entries) name no CVE. Their title ("WordPress Plugin Total Upkeep 1.14.9 - …") is matched against the plugin's or theme's slug, readme name and WordPress.org name, word for word (so the old "wp-FileManager" plugin is not taken for "WP File Manager"); the name must be followed by a version or nothing, so a longer name ("Contact Form 7 to Database Extension") does not match a shorter one. When both versions are known, "< X" and "before X" need the detected version below X, and "<= X" or a plain "X" need it at X or below. Shown under the plugin or theme, apart from its vulnerabilities | A name match: it may not apply |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Up to 5 GitHub repositories per CVE that claim a proof of concept | **Unreviewed**: some are fake, and some have carried malware |

These are links only: cmsrecon never downloads, runs or adapts exploit code, and exploitation stays out of scope. Read any code before running it, and only against systems you are authorized to test. The CLI shows a count per source and the first three links (all of them with `-v`); possible vulnerabilities count how many have one.

Versions outside every source's range are not reported. Each match shows the affected ranges, the first fixed version above the detected one (for core, the fix on the same branch), or that no fix exists, the CVSS score, CVEs, CWE and references. Core vulnerabilities are only matched against a known version: every WordPress vulnerability ever published "may" apply to an unknown one. A notice says when the data is missing, comes from the CVE List only, or is more than 7 days old.

## Output

| Format | Release |
|---|---|
| CLI (colored, `--no-color`, `-v` for evidence, `--possible` to list possible vulnerabilities) | v1 **built** |
| Live progress on stderr when it is a terminal: a status line with the running steps, the elapsed time and the request count, and a line for each finished step with its result (`--no-progress` to turn it off). `cmsrecon update` shows each source the same way, with the megabytes downloaded and the speed | v1 **built** |
| JSON, documented in [json-report.md](json-report.md) | v1 **built** |
| A summary at the end of the CLI report and in the JSON: the critical, high and medium findings and the confirmed and likely vulnerabilities, most severe first; "not checked" instead of "none" without vulnerability data | v1 **built** |
| HTML (one self-contained page: no script, no external file, printable) and Markdown, with every value from the target escaped; `cmsrecon report scan.json -o scan.html` renders a saved JSON report again. Without `-f`, the format follows the `-o` file's extension | v1 **built** |
| A short summary on stderr when the report goes to a file | v1 **built** |
| `--log-requests FILE`: every request with its time, method, status, size, duration and error, tab separated | v1 **built** |
| `--dry-run` with the data the scan would use and about how many requests it would send | v1 **built** |
| SARIF | v1.1 |

Exit code 5 says the scan found confirmed or likely vulnerabilities, as WPScan's does; see the [README](../README.md#exit-codes).

`--max-scan-duration` (a duration such as `10m`, or seconds as in WPScan) stops the scan when the time is up: the requests in flight are cancelled, what was found is still matched against the vulnerability data and reported, the status is `timed_out` and the exit code is 4.

## Kentico

A Kentico site gets its own, smaller scan. Signals are combined as independent probabilities and must reach 60%. Kentico's own pages are requested at the root of the application, taken from the URLs of its files, not below a homepage such as `/en-US/home/`.

| Check | How |
|---|---|
| Detection | Cookies (`CMSPreferredCulture`, `CMSCsrfCookie`, `CMSCurrentTheme`, `CMSCookieLevel`, `CMSLandingPageLoaded`), URLs in the pages (`/CMSPages/GetResource.ashx` and other system pages, `/Kentico/Scripts/`, `/_content/Kentico.…`, `/Kentico.Resource/`, `/getmedia/<GUID>/`; `/getattachment/` alone is not enough), the `__CMSCsrfToken` field, the meta generator, and a homepage that redirects to Kentico's login or installer. Outside passive mode, `/CMSPages/logon.aspx`, then `/admin` (Xperience by Kentico), as a fallback |
| Version | The meta generator's build, 90%; 60% when it ends in `.0` (it may leave the hotfix out) or is older than version 8 (the build is not the hotfix) |
| `kentico-support` | medium: a release that is no longer supported; low: Xperience 13 until its support ends on 2026-12-31. Without a version, it is enough that a page or file only Xperience 13 and earlier have was seen |
| `kentico-login` | low: `GET /CMSPages/logon.aspx` with a password field, or `GET /admin` answering with the administration of Xperience by Kentico |
| `kentico-installer` | high: `GET /CMSInstall/install.aspx` showing the database setup |
| `kentico-staging` | low: `GET /CMSPages/Staging/SyncServer.asmx` answers. That does not show that the service is on, and the authentication bypasses are not tested: that would be exploiting it |
| Portal Engine | The site's public pages are built with the Portal Engine or ASPX templates, which Xperience 13 removed: Kentico 12 or earlier, so no longer supported, and vulnerabilities that only concern release 13 are left out. Needs one of Kentico's own signals (`p_lt_` control IDs, `/CMSPages/PortalTemplate.aspx`, `/CMSTemplates/`) and at least 70% together with the view state and `ctl00` IDs any Web Forms page has. Kentico's own pages do not count. The reports list the signals with the text that matched |
| `verbose-errors` | medium: a stack trace or source code in an answer the scan got; low: only the .NET and ASP.NET versions. Nothing is sent to cause an error |
| `weak-tls` | low: `https` only, up to four TLS handshakes that offer only TLS 1.0, TLS 1.1, 3DES and RC4, or RSA key exchange. Only what is accepted is reported. Not in passive mode, and not with `--proxy`. DHE, EXPORT and NULL suites are not covered: use a tool such as testssl.sh for the full list |
| `cookie-flags` | info; low for a session or login cookie without `Secure` or `HttpOnly`. Values are never reported |
| `missing-integrity` | info: scripts and stylesheets from other hosts without `integrity`. Services whose files change without notice (tag managers, fonts, captchas, ...) are left out, as they cannot be pinned |
| `firewall` | info: a firewall or CDN recognized by its cookies or headers (FortiWeb, Imperva, Cloudflare, F5, Akamai, AWS WAF, Sucuri) |
| `kentico-hardening` | info: every one of Kentico's own pages that was tried is missing or blocked |
| Pages checked | The report lists the login, administration, installer and staging pages with what each gave: found, not found, blocked (401, 403, 429 or a firewall), redirected, unclear or no answer. None in passive mode |
| Shared with WordPress | Response and security headers, `robots.txt`, JavaScript libraries (from the homepage and the pages it links to, `.aspx` included) |

Vulnerabilities come from the CVE List: records whose vendor or product is Kentico or, for older records that name no product, whose description is about Kentico. Those give a range per branch in words ("9.0 before 9.0.51 and 10.0 before 10.0.48"), which is read from the description. With an unknown version every match is **possible**, without those limited to release 13 and earlier when the administration is that of Xperience by Kentico. A range without a lower bound that ends on a newer major version than the detected one is at most **likely**. With an unknown version the reports group them by the newest release affected, and give the fix of each release line. Older records have no CVSS score in the CVE List, so NVD's is built in, and the title says when Kentico disputes the vulnerability.

## Compared with WPScan

What WPScan does, from its public documentation and the names of its finders, and where cmsrecon stands. cmsrecon shares no code or data with WPScan.

| WPScan | cmsrecon |
|---|---|
| Interesting findings (19 finders) | All built, same checks; the XML-RPC and full path disclosure checks go further (see [interesting findings](#interesting-findings)) |
| Core version from feed generators, meta tags and readme | Built, plus core `?ver=` and `version.php` served as source |
| Core version from unique file fingerprints | Built, from WordPress.org's own checksums of every release since 3.0; files are picked one at a time to split the remaining versions, so a few requests are enough |
| Main theme from CSS links, body classes and WooFramework; version from `style.css` | Built |
| Themes and plugins from homepage and 404 page URLs, comments, headers, body patterns, JavaScript variables, XPath, the REST API | Built, plus a small crawl, sitemaps, REST namespaces and directory listings |
| `--plugins-detection` / `--themes-detection` (passive by default, mixed, aggressive) | Built, same meaning and default |
| `--plugins-list`, `--themes-list` | Built |
| `--wp-content-dir`, `--wp-plugins-dir` | Built |
| `--stealthy` (random User-Agent, passive) | Built |
| Plugin version from the readme | Built, plus changelog files and file banners |
| Last updated, directory listing and error log of each plugin and theme | Built |
| Users from author IDs, posts, sitemaps (core and Yoast), oEmbed, feeds, the REST API | Built |
| Users from login error messages | Never: one login attempt per username can lock accounts |
| Password attacks through `wp-login.php` and XML-RPC | Never |
| Timthumbs (`-e tt`) | Built, in the folders of the themes and plugins found |
| Media (`-e m`, attachment ID brute force) | Built; the REST API first, which lists a hundred files per request, IDs only when it is closed |
| Vulnerability data from the WPScan API (token, daily quota) | Offline data from Wordfence, the CVE List and retire.js, with verdicts and possible vulnerabilities summed up |
| Exit code 5 when vulnerable | Built (confirmed or likely vulnerabilities) |
| `--max-scan-duration` | Built; the partial report is still written (exit code 4) |
| Exploit references (Exploit-DB, Metasploit) in its vulnerability data | Built from Exploit-DB, Metasploit, Nuclei templates and PoC-in-GitHub, by CVE, with how far each source can be trusted |
| `--plugins-threshold` / `--themes-threshold` | Not needed: brute force is off by default and its size is chosen with `-e` |
| JavaScript library vulnerabilities | Not a WPScan finder; built in cmsrecon |
| Whether a vulnerability needs an account (in the title its API returns) | Read from the title and the CVSS vector into `access`: no account, the role, a victim's action, and whether open registration gives the account; the summary is ordered by it |
| `--wp-version-all`, `--plugins-version-all` (every version finder instead of stopping at the first) | `--aggressive`: by default the finders run from the cheapest to the dearest and stop once the version is settled |
| Plugin version from file fingerprints (for the plugins its data covers) | Built for every plugin WordPress.org hosts, from WordPress.org's own checksums of each release, asked at scan time and cached |
| `--throttle`, `--max-threads` | Built, plus `--rate` (10 requests per second by default), automatic slowdown and pauses when the site struggles, and checks ordered so that a ban costs the least |
| Interesting findings beyond WordPress's own files | Missing security headers, end-of-life PHP, displayed PHP errors, exposed `.git`, `.env`, `phpinfo()`, PHP error log and database repair page; more with `--aggressive` |
| `--vhost`, `--login-uri` | Built, plus `--resolve` to connect to a given address (a server behind a CDN) |
| Option names (`--url`, `--max-threads`, `--request-timeout`, `--disable-tls-checks`, `--rua`, `--cookie-string`, `--headers`) and units (`--throttle` in milliseconds, `--request-timeout` in seconds) | Accepted as aliases; options cmsrecon does not have, such as `--passwords`, get an error that says why or what to use |
| Config file (`~/.wpscan/scan.yml`) | `<user config dir>/cmsrecon/config`, one `option = value` per line, for both the scan and the update |
| CLI and JSON output | Built, plus HTML and Markdown reports and `cmsrecon report` to render a saved scan again |
