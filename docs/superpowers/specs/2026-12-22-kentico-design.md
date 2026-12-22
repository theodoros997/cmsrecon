# Kentico support (small version)

**Why:** cmsrecon stops on anything but WordPress. Kentico sites come up in assessments, four Kentico CVEs are on CISA's
exploited list, and support for Xperience 13 ends on 2026-12-31.

**Goals:** recognize Kentico; report its login page, installer and staging endpoint, its support status, outdated
JavaScript libraries, and the CVEs that apply or may apply.

**Non-goals:** plugins, themes and users (no public catalogue); fingerprinting the hotfix from file hashes (later, once
checked on a real site). **Anti-goals:** exploiting anything (no staging authentication bypass request), and presenting a
guess as a confirmed vulnerability.

**Approaches:** (1) a separate scan path beside the WordPress one, sharing the client, crawl, library detection, matching
and reports: **chosen**, WordPress scans stay as they are; (2) a general CMS plugin interface: too much for one more CMS;
(3) only a "this is Kentico" message with Nuclei commands: finds no CVE.

**Design**

- Pre-flight: WordPress evidence wins. Without any, Kentico is looked for in cookies, URLs, the generator and hidden
  fields; outside passive mode, then in `/CMSPages/logon.aspx`. A homepage that redirects to Kentico's login is read.
- `Result.Kentico` holds product, evidence, version and vulnerabilities; the WordPress fields stay empty.
- The version comes from the generator tag only. Unknown is the usual case: vulnerabilities are then *possible*.
- CVE List records about Kentico are stored with kind `kentico`. Old records have no structured versions, so per-branch
  ranges are read from the description ("9.0 before 9.0.51 and 10.0 before 10.0.48").
- A range with no lower bound that ends on a newer major version is at most *likely* for an older one.
- Data downloaded before this change has no Kentico records: the scan says so, and `update` downloads the release again.
