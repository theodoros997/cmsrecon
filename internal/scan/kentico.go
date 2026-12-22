package scan

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theodoros997/cmsrecon/internal/httpclient"
	"github.com/theodoros997/cmsrecon/internal/vulndb"
)

// Kentico sites get a small scan of their own: what the product is, its
// login page, installer and staging endpoint, its support status, the
// JavaScript libraries, and the vulnerabilities of its version. Kentico
// has no public catalogue of plugins to look for.

const (
	idKenticoInstaller = "kentico-installer"
	idKenticoSupport   = "kentico-support"
	idKenticoStaging   = "kentico-staging"
	idKenticoLogin     = "kentico-login"
)

const (
	kenticoLoginPath     = "CMSPages/logon.aspx"
	xperienceAdminPath   = "admin" // of Xperience by Kentico
	kenticoInstallerPath = "CMSInstall/install.aspx"
	kenticoStagingPath   = "CMSPages/Staging/SyncServer.asmx"
)

// minKenticoConfidence is what the signals must reach together.
const minKenticoConfidence = 60

// kentico13End is the last day of support of Kentico Xperience 13, the
// last release before Xperience by Kentico.
var kentico13End = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

// Signals of Kentico. The legacy ones only exist up to Xperience 13:
// Xperience by Kentico has no Web Forms pages and other script paths.
var (
	kenticoCookies = []struct {
		name       string
		confidence int
		legacy     bool
	}{
		{"CMSPreferredCulture", 90, false},
		{"CMSCsrfCookie", 95, true},
		{"CMSCurrentTheme", 80, true},
		{"CMSCookieLevel", 80, false},
		{"CMSLandingPageLoaded", 80, false},
	}
	kenticoURLs = []struct {
		method     string
		re         *regexp.Regexp
		confidence int
		legacy     bool
	}{
		{"Kentico system URL", regexp.MustCompile(`(?i)/CMSPages/(?:GetResource\.ashx|GetDocLink\.ashx|GetFile\.aspx|PortalTemplate\.aspx|logon\.aspx)|/CMS(?:Scripts|Modules|WebParts)/`), 95, true},
		{"Kentico MVC files", regexp.MustCompile(`(?i)/Kentico/(?:Scripts|Content)/`), 85, true},
		{"Kentico page builder files", regexp.MustCompile(`(?i)/_content/Kentico\.|/Kentico\.(?:Resource|Activities|PageBuilder|FormBuilder|Components)/`), 90, false},
		{"Kentico media library URL", regexp.MustCompile(`(?i)/getmedia/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/`), 60, false},
		{"Kentico attachment URL", regexp.MustCompile(`(?i)/getattachment/`), 40, false},
	}
	kenticoCSRFRe = regexp.MustCompile(`(?i)(?:id|name)=["']__CMSCsrfToken["']`)

	// "Kentico 8.2 (build 8.2.41) FREE LICENSE", "Kentico CMS 7.0 (build 7.0.4737)".
	kenticoGeneratorRe = regexp.MustCompile(`(?i)^kentico\b(?:\s+(?:cms|xperience))*(?:\s+(\d+(?:\.\d+)*))?[^(]*(?:\(build\s+(\d+(?:\.\d+)+)\))?`)

	// Where a Kentico administration or an unconfigured site sends its
	// homepage: these are read as they are, since their folder is no page.
	kenticoEntryRe = regexp.MustCompile(`(?i)^(.*/)(?:CMSPages/logon\.aspx|Admin/CMSAdministration\.aspx|CMSInstall/install\.aspx)$`)

	// The application's own files, which are always at its root.
	kenticoRootRe = regexp.MustCompile(`(?i)^(.*?/)(?:CMS(?:Pages|Scripts|Modules|WebParts)/|_content/Kentico\.|Kentico/(?:Scripts|Content)/|Kentico\.(?:Resource|Activities|PageBuilder|FormBuilder|Components)/)`)

	// The language a URL starts with: "el-GR/", "en/".
	kenticoCultureRe = regexp.MustCompile(`^[A-Za-z]{2}(?:-[A-Za-z]{2,4})?(?:/|$)`)

	kenticoLogonPageRe = regexp.MustCompile(`(?i)class=["'][^"']*\blogon-page\b`)
	passwordInputRe    = regexp.MustCompile(`(?i)<input[^>]+type=["']?password`)
	kenticoLoginRe     = regexp.MustCompile(`(?i)/CMSPages/|class=["'][^"']*\blogon-page\b`)

	// The administration of Xperience by Kentico is a script application:
	// its page has no form, but names its modules.
	xperienceAdminRe = regexp.MustCompile(`(?i)<title>\s*Xperience Admin\b|@kentico/xperience-admin-`)

	crawlSkipKenticoRe = regexp.MustCompile(`(?i)/(?:CMSPages|CMSModules|CMSInstall|CMSScripts|Admin|getmedia|getattachment)(?:/|$)`)
)

// detectKentico looks for Kentico in the pages fetched so far and, unless
// the mode is passive, in its login page. It returns nil without enough
// evidence.
func (s *Scanner) detectKentico(ctx context.Context) *Kentico {
	k := &Kentico{Version: &Version{}}
	var versions []Evidence
	add := func(legacy bool, e Evidence) {
		k.Legacy = k.Legacy || legacy
		k.Evidence = append(k.Evidence, e)
	}
	for _, p := range s.pages() {
		if p.resp == nil {
			continue
		}
		u := p.resp.URL.String()
		for _, c := range (&http.Response{Header: p.resp.Header}).Cookies() {
			for _, kc := range kenticoCookies {
				if strings.EqualFold(c.Name, kc.name) {
					add(kc.legacy, Evidence{Method: kc.name + " cookie", Mode: modePassive, URL: u, Confidence: kc.confidence})
				}
			}
		}
		for _, sig := range kenticoURLs {
			for _, x := range s.scopedURLs(p.page) {
				if sig.re.MatchString(x.Path) {
					add(sig.legacy, Evidence{Method: sig.method + " in the " + p.label, Mode: modePassive, URL: u, Value: x.String(), Confidence: sig.confidence})
					break
				}
			}
		}
		if kenticoCSRFRe.Match(p.resp.Body) {
			add(true, Evidence{Method: "Kentico form token in the " + p.label, Mode: modePassive, URL: u, Confidence: 95})
		}
		for _, g := range p.generators {
			if !kenticoGeneratorRe.MatchString(g) {
				continue
			}
			add(false, Evidence{Method: "Meta generator", Mode: modePassive, URL: u, Value: g, Confidence: 100})
			if n, conf := kenticoGenerator(g); n != "" {
				versions = append(versions, Evidence{Method: "Meta generator", Mode: modePassive, URL: u, Value: n, Confidence: conf})
			}
		}
	}
	if kenticoEntryRe.MatchString(s.home.resp.URL.Path) {
		add(true, Evidence{Method: "Homepage redirect", Mode: modePassive, URL: s.base.String(), Value: s.home.resp.URL.String(), Confidence: 95})
	}
	if combine(k.Evidence) < minKenticoConfidence && s.aggressive() {
		if u, legacy := s.kenticoLogin(ctx); u != "" {
			k.current = !legacy
			add(legacy, Evidence{Method: "Login page", Mode: modeAggressive, URL: u, Confidence: 95})
		}
	}
	if combine(k.Evidence) < minKenticoConfidence {
		return nil
	}
	sortEvidence(k.Evidence)
	k.Confidence = combine(k.Evidence)
	k.Version = combineVersions(versions)
	k.WebForms = s.kenticoWebForms(s.pages())
	k.setProduct()
	return k
}

// kenticoGenerator reads the version from a generator tag, with its
// confidence. Before version 8 the build is not the hotfix, and a build
// that ends in 0 may leave the hotfix out, so those are less certain.
func kenticoGenerator(g string) (string, int) {
	m := kenticoGeneratorRe.FindStringSubmatch(g)
	if m == nil {
		return "", 0
	}
	release, build := m[1], m[2]
	switch {
	case build != "" && kenticoMajor(build) >= 8:
		if strings.HasSuffix(build, ".0") {
			return build, 60
		}
		return build, 90
	case release != "":
		return release, 60
	}
	return "", 0
}

func kenticoMajor(v string) int {
	head, _, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(head)
	return n
}

// setProduct names the product as closely as the evidence allows.
func (k *Kentico) setProduct() {
	switch m := kenticoMajor(k.Version.Number); {
	case m > 13, m == 0 && k.current:
		k.Product = "Xperience by Kentico"
	case m == 13:
		k.Product = "Kentico Xperience 13"
	case m > 0:
		k.Product = fmt.Sprintf("Kentico %d", m)
	case len(k.WebForms) > 0:
		k.Product = "Kentico 12 or earlier"
	case k.Legacy:
		k.Product = "Kentico (Xperience 13 or earlier)"
	default:
		k.Product = "Kentico"
	}
}

// Signals of the Portal Engine and of ASPX templates in a public page. Any
// Web Forms page has a view state and ctl00 IDs, so one of Kentico's own
// signals is needed too: another application may share the host. "p_lt_"
// starts the IDs of the Portal Engine's web part zones.
var webFormsSignals = []struct {
	method     string
	re         *regexp.Regexp
	confidence int
	own        bool // only Kentico has it
}{
	{"Portal Engine control IDs (p_lt_)", regexp.MustCompile(`(?i)\b(?:id|name)=["']p(?:_lt_|\$lt\$)`), 90, true},
	{"Portal Engine page template URL", regexp.MustCompile(`(?i)/CMSPages/PortalTemplate\.aspx`), 90, true},
	{"Web Forms view state", regexp.MustCompile(`(?i)\bname=["']__VIEWSTATE["']`), 60, false},
	{"CMSTemplates folder", regexp.MustCompile(`(?i)/CMSTemplates/`), 60, true},
	{"Web Forms control IDs (ctl00)", regexp.MustCompile(`(?i)\b(?:id|name)=["']ctl00[_$]`), 30, false},
}

// kenticoWebForms returns what shows that the site's own pages are built
// with Web Forms, or nil when it is not enough. The administration is left
// out: that of Xperience 13 may still use Web Forms.
func (s *Scanner) kenticoWebForms(pages []labelledPage) []Evidence {
	if kenticoEntryRe.MatchString(s.home.resp.URL.Path) {
		return nil
	}
	var ev []Evidence
	own := false
	for _, sig := range webFormsSignals {
		for _, p := range pages {
			if p.page == nil || p.resp == nil || p.resp.StatusCode != http.StatusOK || crawlSkipKenticoRe.MatchString(p.resp.URL.Path) || kenticoLogonPageRe.Match(p.resp.Body) {
				continue
			}
			if loc := sig.re.FindIndex(p.resp.Body); loc != nil {
				ev = append(ev, Evidence{Method: sig.method, Mode: p.mode, URL: p.resp.URL.String(), Value: matchedText(p.resp.Body, loc), Confidence: sig.confidence})
				own = own || sig.own
				break
			}
		}
	}
	if !own || combine(ev) < vulndb.ConfirmedConfidence {
		return nil
	}
	sortEvidence(ev)
	return ev
}

// matchedText is what a signal matched in a page, with the rest of the
// attribute or URL it is in, so that a reader can search the page for it.
func matchedText(body []byte, loc []int) string {
	const around = 100
	edge := func(r rune) bool { return strings.ContainsRune("\"'<>() \t\r\n", r) }
	from, to := loc[0], loc[1]
	before := body[max(0, from-around):from]
	from -= len(before) - 1 - bytes.LastIndexFunc(before, edge)
	after := body[to:min(len(body), to+around)]
	if i := bytes.IndexFunc(after, edge); i >= 0 {
		after = after[:i]
	}
	to += len(after)
	if q := body[loc[1]-1]; to < len(body) && q != '"' && q != '\'' && bytes.ContainsAny(body[loc[0]:loc[1]], "\"'") {
		to++ // the closing quote of name="value"
	}
	return strings.ToValidUTF8(string(body[from:to]), "")
}

// runKenticoChecks is the Kentico counterpart of runChecks.
func (s *Scanner) runKenticoChecks(ctx context.Context) {
	st := s.steps()
	k := s.res.Kentico
	st.Start(stepFindings)
	st.Start(stepJS)
	var wg sync.WaitGroup
	for _, check := range []func(context.Context) []Finding{
		s.checkHeaders, s.checkSecurityHeaders, s.checkCookieFlags, s.checkFirewall, s.checkWeakTLS, s.checkRobots, s.checkKenticoLogin, s.checkKenticoInstaller, s.checkKenticoStaging,
	} {
		wg.Go(func() {
			if f := check(ctx); len(f) > 0 {
				s.setResult(func(r *Result) { r.InterestingFindings = append(r.InterestingFindings, f...) })
			}
		})
	}
	wg.Go(func() {
		libs := s.detectJSLibraries(ctx)
		s.setResult(func(r *Result) { r.JSLibraries = libs })
		s.endStep(ctx, stepJS, countSummary(len(libs), "found", "none found"))
	})
	wg.Wait()
	slices.SortFunc(k.Pages, func(a, b KenticoPage) int { return strings.Compare(a.Name, b.Name) })

	// These read every page the checks above fetched.
	read := append(s.pages(), s.sitePages(ctx).pages...)
	k.WebForms = s.kenticoWebForms(read)
	s.res.InterestingFindings = append(s.res.InterestingFindings, s.checkIntegrity(read)...)
	s.res.InterestingFindings = append(s.res.InterestingFindings, s.checkVerboseErrors(read)...)
	s.res.InterestingFindings = append(s.res.InterestingFindings, kenticoHardening(k, s.base.String())...)

	// Pages only the older products have answered: that says which it is.
	for _, f := range s.res.InterestingFindings {
		if f.ID == idKenticoLogin {
			k.current = strings.HasSuffix(f.URL, "/"+xperienceAdminPath)
			k.Legacy = k.Legacy || !k.current
		}
		if f.ID == idKenticoInstaller || f.ID == idKenticoStaging {
			k.Legacy = true
		}
	}
	k.setProduct()
	s.res.InterestingFindings = append(s.res.InterestingFindings, kenticoSupport(k, s.base.String(), s.res.StartedAt)...)
	s.endStep(ctx, stepFindings, s.findingsSummary())

	st.Start(stepVulns)
	s.matchKentico()
	s.matchVulnerabilities()
	st.Done(stepVulns, s.vulnSummary())
}

// matchKentico attaches the vulnerabilities of Kentico itself.
func (s *Scanner) matchKentico() {
	k := s.res.Kentico
	k.VulnerabilitiesChecked = len(s.data.vulns.Advisories(vulndb.KindKentico, vulndb.KenticoSlug)) > 0
	if !k.VulnerabilitiesChecked {
		if !s.data.vulns.Empty() {
			s.notice("The vulnerability data has no Kentico vulnerabilities, so none were matched: run \"cmsrecon update\" (its cve source) to add them.")
		}
		return
	}
	ms := vulndb.MatchKentico(s.data.vulns, detected(k.Version))
	if k.current && !k.Legacy && k.Version.Number == "" {
		ms = vulndb.WithoutLegacyKentico(ms)
	}
	if len(k.WebForms) > 0 && k.Version.Number == "" {
		ms = vulndb.KenticoUpTo(ms, 12)
	}
	k.Vulnerabilities, k.Possible = s.splitPossible(ms)
}

// kenticoSupport reports a release that gets no more hotfixes, or soon
// will not. Without a version it is enough to know that the product is
// Xperience 13 or earlier.
func kenticoSupport(k *Kentico, u string, now time.Time) []Finding {
	m := kenticoMajor(k.Version.Number)
	if m > 13 || m == 0 && !k.Legacy {
		return nil
	}
	ended := !now.Before(kentico13End.AddDate(0, 0, 1))
	end := kentico13End.Format("2006-01-02")
	ev := Evidence{Method: "Product and version detected", Mode: modePassive, URL: u, Value: k.Version.Number, Confidence: k.Version.Confidence}
	if m == 0 {
		ev.Confidence = max(k.Confidence, minKenticoConfidence)
	}
	sev, title, entry := SeverityMedium, "", "Kentico publishes no more hotfixes for it, security ones included. The current product is Xperience by Kentico."
	switch {
	case m > 0 && m < 13:
		title = fmt.Sprintf("Kentico %d is no longer supported", m)
	case m == 0 && len(k.WebForms) > 0:
		title = "This Kentico release is no longer supported (Kentico 12 or earlier)"
		entry = "Its pages are built with the Portal Engine or ASPX templates, which Xperience 13 removed. " + entry
	case ended && m == 13:
		title = "Kentico Xperience 13 is no longer supported (since " + end + ")"
	case ended:
		title = "This Kentico release is no longer supported (Xperience 13 or earlier; support ended on " + end + ")"
	case m == 13:
		sev, title = SeverityLow, "Support for Kentico Xperience 13 ends on "+end
		entry = "After that date Kentico publishes no more hotfixes for it, security ones included."
	default:
		sev, title = SeverityLow, "Support for this Kentico release ends on "+end+", or has ended"
		entry = "It is Xperience 13, supported until that date, or an earlier release, which is not supported any more."
	}
	f := finding(idKenticoSupport, title, sev, u, ev, entry)
	if m == 0 && len(k.WebForms) > 0 {
		f[0].Evidence = k.WebForms
		f[0].Confidence = combine(k.WebForms)
	}
	f[0].References = []string{"https://docs.kentico.com/13/installation/system-requirements"}
	return f
}

// kenticoRoot is where the application is installed. The scanned URL is
// often a page below it: a homepage that redirects to "/en-US/home/". The
// URLs of Kentico's own files in the pages tell; without any, it is the
// root of the host.
func (s *Scanner) kenticoRoot() *url.URL {
	at := func(p string) *url.URL {
		return &url.URL{Scheme: s.base.Scheme, Host: s.base.Host, Path: p}
	}
	if m := kenticoEntryRe.FindStringSubmatch(s.home.resp.URL.Path); m != nil {
		return at(m[1])
	}
	for _, p := range s.pages() {
		if p.resp == nil {
			continue
		}
		for _, u := range s.scopedURLs(p.page) {
			if m := kenticoRootRe.FindStringSubmatch(u.Path); m != nil && strings.EqualFold(u.Host, s.base.Host) && strings.HasPrefix(s.base.Path, m[1]) {
				return at(m[1])
			}
		}
	}
	return at("/")
}

// kenticoPage requests one of Kentico's own pages and returns its URL and
// the answer when is recognizes it. What came back is noted in the result
// either way.
func (s *Scanner) kenticoPage(ctx context.Context, name, ref string, is func(body []byte) bool) (string, *httpclient.Response) {
	u := s.kenticoRoot().ResolveReference(&url.URL{Path: ref})
	p := KenticoPage{Name: name, URL: u.String()}
	// The homepage may have led to this very page.
	res := s.home.resp
	isHome := strings.EqualFold(res.URL.Path, u.Path) && res.StatusCode == http.StatusOK
	if !isHome {
		res = s.get(ctx, u.String())
	}
	if res != nil {
		p.Status = res.StatusCode
		s.setResult(func(*Result) {
			s.kenticoAnswers = append(s.kenticoAnswers, labelledPage{p.Name, modeAggressive, &page{resp: res}})
		})
	}
	switch {
	case res == nil:
		p.Result = PageNoAnswer
	case res.Blocked != "" || res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 429:
		p.Result = PageBlocked
	case !isHome && s.isNotFound(ctx, u, res):
		p.Result = PageNotFound
	case res.IsRedirect():
		p.Result = PageRedirected
		if loc, err := res.Location(); err == nil {
			p.RedirectsTo = loc.String()
		}
	case res.StatusCode == http.StatusOK && is(res.Body):
		p.Result = PageFound
	default:
		p.Result = PageUnclear
	}
	s.setResult(func(r *Result) {
		// While Kentico is still being detected there is no result yet.
		if r.Kentico != nil {
			r.Kentico.Pages = append(r.Kentico.Pages, p)
		}
	})
	if p.Result != PageFound {
		return "", nil
	}
	return p.URL, res
}

// kenticoLogin returns the URL of Kentico's login page, or "", and whether
// it is the one of Xperience 13 and earlier.
func (s *Scanner) kenticoLogin(ctx context.Context) (u string, legacy bool) {
	u, _ = s.kenticoPage(ctx, "Login page (Xperience 13 and earlier)", kenticoLoginPath, func(b []byte) bool {
		return passwordInputRe.Match(b) && kenticoLoginRe.Match(b)
	})
	if u != "" {
		return u, true
	}
	u, _ = s.kenticoPage(ctx, "Administration (Xperience by Kentico)", xperienceAdminPath, xperienceAdminRe.Match)
	return u, false
}

func (s *Scanner) checkKenticoLogin(ctx context.Context) []Finding {
	if !s.aggressive() {
		return nil
	}
	u, _ := s.kenticoLogin(ctx)
	if u == "" {
		return nil
	}
	return finding(idKenticoLogin, "The Kentico administration login page is public", SeverityLow, u, direct(u, 100),
		"Allow the administration (/admin and, up to Xperience 13, /CMSPages/logon.aspx) from trusted addresses only.")
}

func (s *Scanner) checkKenticoInstaller(ctx context.Context) []Finding {
	if !s.aggressive() {
		return nil
	}
	u, _ := s.kenticoPage(ctx, "Installer", kenticoInstallerPath, func(b []byte) bool {
		return bytes.Contains(b, []byte("Database Setup")) && bytes.Contains(b, []byte("SQLServer"))
	})
	if u == "" {
		return nil
	}
	f := finding(idKenticoInstaller, "The Kentico installer is reachable", SeverityHigh, u, direct(u, 90),
		"It shows the database setup. Before 9.0.51 and 10.0.48 it lets anyone become administrator (CVE-2017-17736).",
		"Remove the CMSInstall folder or block access to it. This page was only opened, not used.")
	f[0].References = []string{"https://nvd.nist.gov/vuln/detail/CVE-2017-17736"}
	return f
}

func (s *Scanner) checkKenticoStaging(ctx context.Context) []Finding {
	if !s.aggressive() {
		return nil
	}
	u, _ := s.kenticoPage(ctx, "Staging service", kenticoStagingPath, func(b []byte) bool {
		return bytes.Contains(b, []byte("SyncServer"))
	})
	if u == "" {
		return nil
	}
	f := finding(idKenticoStaging, "The Kentico staging service endpoint is reachable", SeverityLow, u, direct(u, 95),
		"The page may answer even when the service is off (the default); whether it is on was not tested.",
		"When it is on with a user name and password, releases before 13.0.178 can be taken over without logging in (CVE-2025-2746, CVE-2025-2747, CVE-2019-10068).",
		"To test it, with permission: nuclei -id CVE-2025-2746,CVE-2025-2747,CVE-2019-10068")
	f[0].References = []string{"https://labs.watchtowr.com/bypassing-authentication-like-its-the-90s-pre-auth-rce-chain-s-in-kentico-xperience-cms/"}
	return f
}

// kenticoCrawlable is crawlable for a Kentico site: its pages may end in
// .aspx, and links with a query are not followed.
func (s *Scanner) kenticoCrawlable(u *url.URL) bool {
	if !s.client.InScope(u) || !strings.HasPrefix(u.Path, s.kenticoRoot().Path) || u.RawQuery != "" || crawlSkipKenticoRe.MatchString(u.Path) {
		return false
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case "", ".aspx", ".html", ".htm":
		return true
	}
	return false
}
