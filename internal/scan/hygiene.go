package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/theodoros997/cmsrecon/internal/httpclient"
)

// Configuration checks that say nothing about the CMS but belong in a
// report. All but the TLS one read answers the scan already has.

const (
	idCookieFlags      = "cookie-flags"
	idFirewall         = "firewall"
	idWeakTLS          = "weak-tls"
	idNoIntegrity      = "missing-integrity"
	idVerboseErrors    = "verbose-errors"
	idKenticoHardening = "kentico-hardening"
)

// sessionCookieRe matches the cookies that carry a session or a login.
var sessionCookieRe = regexp.MustCompile(`(?i)sess|auth|identity|csrf|antiforgery`)

// checkCookieFlags lists the cookies the read pages set without Secure,
// HttpOnly or SameSite. Values are never written down.
func (s *Scanner) checkCookieFlags(context.Context) []Finding {
	if !s.passive() {
		return nil
	}
	var entries []string
	sev := SeverityInfo
	seen := map[string]bool{}
	for _, p := range s.pages() {
		if p.resp == nil {
			continue
		}
		for _, c := range (&http.Response{Header: p.resp.Header}).Cookies() {
			if seen[c.Name] || c.MaxAge < 0 {
				continue
			}
			seen[c.Name] = true
			var missing []string
			if !c.Secure && s.base.Scheme == "https" {
				missing = append(missing, "Secure")
			}
			if !c.HttpOnly {
				missing = append(missing, "HttpOnly")
			}
			if sessionCookieRe.MatchString(c.Name) && len(missing) > 0 {
				sev = SeverityLow
			}
			if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
				missing = append(missing, "SameSite")
			}
			if len(missing) > 0 {
				entries = append(entries, c.Name+": no "+strings.Join(missing, ", "))
			}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	slices.Sort(entries)
	ev := Evidence{Method: "Set-Cookie headers", Mode: modePassive, URL: s.base.String(), Confidence: 100}
	return finding(idCookieFlags, "Cookies are set without security flags", sev, s.base.String(), ev, entries...)
}

// firewallCookies and firewallHeaders are what firewalls and the CDNs that
// include one add to answers.
var (
	firewallCookies = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`(?i)^(?:cookiesession1|FORTIWAFSID)$`), "FortiWeb"},
		{regexp.MustCompile(`(?i)^(?:visid_incap_|incap_ses_|nlbi_)`), "Imperva"},
		{regexp.MustCompile(`(?i)^(?:__cf_bm|cf_clearance|__cfruid)$`), "Cloudflare"},
		{regexp.MustCompile(`^TS[0-9a-f]{8}(?:[0-9a-f]{3})?$`), "F5 BIG-IP ASM"},
		{regexp.MustCompile(`(?i)^(?:ak_bmsc|bm_sz|_abck)$`), "Akamai"},
		{regexp.MustCompile(`(?i)^aws-waf-token$`), "AWS WAF"},
	}
	firewallHeaders = map[string]string{
		"Cf-Ray": "Cloudflare", "X-Sucuri-Id": "Sucuri", "X-Iinfo": "Imperva",
	}
)

// checkFirewall names the web application firewall in front of the site.
// It explains blocked answers, and that the site may hold more than shown.
func (s *Scanner) checkFirewall(context.Context) []Finding {
	if !s.passive() {
		return nil
	}
	var names, signals []string
	add := func(name, signal string) {
		if !slices.Contains(names, name) {
			names = append(names, name)
			signals = append(signals, signal)
		}
	}
	for _, p := range s.pages() {
		if p.resp == nil {
			continue
		}
		for _, c := range (&http.Response{Header: p.resp.Header}).Cookies() {
			for _, f := range firewallCookies {
				if f.re.MatchString(c.Name) {
					add(f.name, c.Name+" cookie")
				}
			}
		}
		for h, name := range firewallHeaders {
			if p.resp.Header.Get(h) != "" {
				add(name, h+" header")
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	ev := Evidence{Method: "Cookies and headers of a firewall", Mode: modePassive, URL: s.base.String(), Value: strings.Join(signals, ", "), Confidence: 80}
	return finding(idFirewall, "A web application firewall or CDN is in front: "+strings.Join(names, ", "), SeverityInfo, s.base.String(), ev,
		"Seen: "+strings.Join(signals, ", "), "It may block or change what this scan sees; it does not fix what is behind it.")
}

// checkWeakTLS makes a few TLS handshakes that offer only an old version or
// weak cipher suites. Only what was accepted is reported: a handshake that
// fails may have been refused or lost.
func (s *Scanner) checkWeakTLS(ctx context.Context) []Finding {
	if !s.aggressive() || !s.client.CanProbeTLS(s.base) {
		return nil
	}
	var entries []string
	for _, p := range httpclient.WeakTLSProbes() {
		if suite := s.client.AcceptsTLS(ctx, s.base, p); suite != "" {
			entries = append(entries, fmt.Sprintf("Accepts %s (negotiated %s)", p.Name, suite))
		}
	}
	if len(entries) == 0 {
		return nil
	}
	entries = append(entries, "Set this where TLS ends, which may be a firewall or load balancer. For the full list of cipher suites, use a tool such as testssl.sh.")
	return finding(idWeakTLS, "Old TLS versions or weak cipher suites are accepted", SeverityLow, s.base.String(),
		Evidence{Method: "TLS handshakes", Mode: modeAggressive, URL: s.base.String(), Confidence: 100}, entries...)
}

// changingHostRe matches services whose files change without notice, which
// cannot be pinned with an integrity attribute.
var changingHostRe = regexp.MustCompile(`(?i)(?:^|\.)(?:googletagmanager\.com|google-analytics\.com|google\.com|gstatic\.com|googleapis\.com|recaptcha\.net|doubleclick\.net|facebook\.net|twitter\.com|linkedin\.com|licdn\.com|hotjar\.com|clarity\.ms|cookiebot\.com|cookielaw\.org|stripe\.com|paypal\.com|youtube\.com|vimeo\.com|typekit\.net|hcaptcha\.com|challenges\.cloudflare\.com)$`)

// checkIntegrity lists the scripts and stylesheets loaded from other hosts
// without an integrity attribute.
func (s *Scanner) checkIntegrity(pages []labelledPage) []Finding {
	var entries []string
	first := ""
	for _, p := range pages {
		if p.page == nil || p.resp == nil {
			continue
		}
		for _, u := range p.noIntegrity {
			host := u.Hostname()
			// Google's hosted libraries are versioned files; the rest of
			// googleapis.com is not.
			if s.client.InScope(u) || changingHostRe.MatchString(host) && !strings.EqualFold(host, "ajax.googleapis.com") {
				continue
			}
			ref := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
			if !slices.Contains(entries, ref) {
				entries = append(entries, ref)
				if first == "" {
					first = p.resp.URL.String()
				}
			}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	ev := Evidence{Method: "Scripts and stylesheets in the pages", Mode: modePassive, URL: first, Confidence: 100}
	return finding(idNoIntegrity, "Files from other hosts are loaded without an integrity check (SRI)", SeverityInfo, first, ev, entries...)
}

var (
	aspErrorRe      = regexp.MustCompile(`(?i)Server Error in '[^'<]*' Application`)
	aspStackRe      = regexp.MustCompile(`(?i)\b(?:Stack Trace|Source Error|Source File):`)
	aspVersionRe    = regexp.MustCompile(`(?i)Microsoft \.NET Framework Version:\s*([\d.]+)(?:;\s*ASP\.NET Version:\s*([\d.]+))?`)
	dotnetExcept    = regexp.MustCompile(`\b[A-Za-z][\w.]*Exception: `)
	dotnetStackLine = regexp.MustCompile(`(?m)^\s+at [A-Za-z_][^\s(]*\([^)\n]*\)`)
)

// verboseError says what an answer reveals about an error: a stack trace or
// source code, or only the versions. Both are empty for a clean page.
func verboseError(res *httpclient.Response) (what, severity string) {
	if res == nil {
		return "", ""
	}
	text := strings.ReplaceAll(parsePage(res).text, "\u00a0", " ")
	if aspErrorRe.MatchString(text) {
		if aspStackRe.MatchString(text) {
			return "a stack trace or source code", SeverityMedium
		}
		if m := aspVersionRe.FindStringSubmatch(text); m != nil {
			v := ".NET Framework " + m[1]
			if m[2] != "" {
				v += ", ASP.NET " + m[2]
			}
			return "the versions: " + v, SeverityLow
		}
	}
	// ASP.NET Core. A page about programming may quote a stack trace, so
	// the answer has to be an error.
	if res.StatusCode >= 500 && dotnetExcept.MatchString(text) && len(dotnetStackLine.FindAllString(text, 2)) == 2 {
		return "a stack trace", SeverityMedium
	}
	return "", ""
}

// checkVerboseErrors reports error pages with internal details among the
// answers the scan got. It sends nothing to cause an error.
func (s *Scanner) checkVerboseErrors(pages []labelledPage) []Finding {
	var entries []string
	var first Evidence
	sev := SeverityLow
	for _, p := range append(slices.Clone(pages), s.kenticoAnswers...) {
		if p.page == nil {
			continue
		}
		what, level := verboseError(p.resp)
		if what == "" {
			continue
		}
		u := p.resp.URL.String()
		if first.URL == "" || level == SeverityMedium && sev != SeverityMedium {
			first = Evidence{Method: "Error page: " + p.label, Mode: p.mode, URL: u, Confidence: 100}
		}
		if level == SeverityMedium {
			sev = level
		}
		if e := u + " shows " + what; !slices.Contains(entries, e) {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		return nil
	}
	return finding(idVerboseErrors, "Error pages show internal details", sev, first.URL, first, entries...)
}

// kenticoHardening says so when none of Kentico's own pages could be
// reached. It is good news about exposure, not about patches.
func kenticoHardening(k *Kentico, u string) []Finding {
	if len(k.Pages) == 0 {
		return nil
	}
	var entries []string
	for _, p := range k.Pages {
		if p.Result != PageNotFound && p.Result != PageBlocked {
			return nil
		}
		entries = append(entries, fmt.Sprintf("%s: %s (HTTP %d)", p.Name, p.Result, p.Status))
	}
	entries = append(entries, "This is about exposure from this address only: it does not show which security fixes are installed.")
	return finding(idKenticoHardening, "Good: Kentico's login, installer and staging pages are not reachable from here", SeverityInfo, u,
		Evidence{Method: "Direct access", Mode: modeAggressive, URL: u, Confidence: 80}, entries...)
}
