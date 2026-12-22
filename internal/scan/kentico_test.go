package scan

import (
	"crypto/tls"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theodoros997/cmsrecon/internal/cli"
	"github.com/theodoros997/cmsrecon/internal/httpclient"
	"github.com/theodoros997/cmsrecon/internal/vulndb"
)

const kenticoLoginHTML = `<html><head><link href="/CMSPages/GetResource.ashx?stylesheetfile=/App_Themes/Default/bootstrap.css" rel="stylesheet" /></head>
<body><form method="post" action="./logon.aspx" id="form1" class="logon-page"><input type="hidden" name="__VIEWSTATE" value="x" />
<input name="Login1$UserName" type="text" /><input name="Login1$Password" type="password" /></form></body></html>`

const kenticoStagingHTML = `<html><head><title>SyncServer Web Service</title></head><body><h1>SyncServer</h1><ul><li>ProcessSynchronizationTaskData</li></ul></body></html>`

// newFakeKentico is a Kentico site whose homepage has head in its <head>.
func newFakeKentico(t *testing.T, head string) *fakeWP {
	f := newFakeWP(t)
	f.fallback = respond(404, "text/html", "<html><body><h1>404</h1><p>There is no such page.</p></body></html>")
	f.routes["/"] = respond(200, "text/html", `<html><head><title>Lab</title>`+head+`</head>
<body><a href="/About-us.aspx">About</a><a href="/CMSPages/logon.aspx">Editors</a><p>Welcome to the lab site, with enough text to be a page.</p></body></html>`,
		"Set-Cookie", "CMSPreferredCulture=en-US; path=/", "Server", "Microsoft-IIS/10.0", "X-AspNet-Version", "4.0.30319")
	f.routes["/About-us.aspx"] = respond(200, "text/html", `<html><head><script src="/scripts/jquery-1.8.3.min.js"></script></head><body>About the lab.</body></html>`)
	return f
}

// kenticoData writes a data directory with two Kentico vulnerabilities.
func kenticoData(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	v := func(cve, to, sev string) *vulndb.Vuln {
		return &vulndb.Vuln{ID: cve, Title: "Kentico " + cve, Kind: vulndb.KindKentico, Slug: vulndb.KenticoSlug, CVE: []string{cve},
			Severity: sev, Affected: []vulndb.Range{{To: to}}, Fixed: []string{to}}
	}
	err := vulndb.WriteSource(filepath.Join(dir, vulndb.CVEFile), &vulndb.SourceFile{Source: vulndb.SourceCVE, UpdatedAt: time.Now(),
		Format: vulndb.CVEFormat, Vulnerabilities: []*vulndb.Vuln{v("CVE-2030-0001", "8.2.10", SeverityHigh), v("CVE-2030-0002", "13.0.178", SeverityCritical)}})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestKenticoScan(t *testing.T) {
	f := newFakeKentico(t, `<meta name="generator" content="Kentico 8.2 (build 8.2.5) FREE LICENSE" />`)
	f.routes["/CMSPages/logon.aspx"] = respond(200, "text/html", kenticoLoginHTML)
	f.routes["/CMSPages/Staging/SyncServer.asmx"] = respond(200, "text/html", kenticoStagingHTML)
	f.routes["/CMSInstall/install.aspx"] = respond(200, "text/html", `<html><title>Kentico Database Setup</title><label>SQLServer</label></html>`)
	o := options(f.URL(), cli.ModeMixed)
	o.DataDir = kenticoData(t)
	r := runScan(t, o)

	k := r.Kentico
	if r.Status != StatusCompleted || k == nil {
		t.Fatalf("status = %s, stop = %+v, kentico = %+v", r.Status, r.Stop, k)
	}
	if r.WordPress != nil {
		t.Errorf("wordpress = %+v", r.WordPress)
	}
	if k.Product != "Kentico 8" || k.Version.Number != "8.2.5" || k.Version.Confidence < vulndb.ConfirmedConfidence {
		t.Errorf("product %q, version %+v", k.Product, k.Version)
	}
	want := []string{idKenticoInstaller, idKenticoSupport, idKenticoStaging, idKenticoLogin, idCookieFlags, idHeaders, idSecurityHeaders}
	if got := findingIDs(r); !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if len(k.Vulnerabilities) != 2 || k.Vulnerabilities[0].Verdict != VerdictConfirmed || k.Vulnerabilities[1].Verdict != VerdictLikely {
		t.Errorf("vulnerabilities = %+v", k.Vulnerabilities)
	}
	if c := r.VulnerabilityCounts; c.Confirmed != 1 || c.Likely != 1 {
		t.Errorf("counts = %+v", c)
	}
	if !r.Summary.VulnerabilitiesChecked || !slices.ContainsFunc(r.Summary.Risks, func(x Risk) bool { return x.Component == "Kentico 8.2.5" }) {
		t.Errorf("summary = %+v", r.Summary)
	}
	// The .aspx page is crawled, for its libraries.
	if len(r.JSLibraries) != 1 || r.JSLibraries[0].Version.Number != "1.8.3" {
		t.Errorf("libraries = %+v", r.JSLibraries)
	}
	for _, req := range f.requested() {
		if strings.Contains(req, "wp-") || !strings.HasPrefix(req, "GET ") && !strings.HasPrefix(req, "HEAD ") {
			t.Errorf("a Kentico scan sent %s", req)
		}
	}
}

func TestKenticoUnknownVersion(t *testing.T) {
	f := newFakeKentico(t, "")
	o := options(f.URL(), cli.ModeMixed)
	o.DataDir = kenticoData(t)
	r := runScan(t, o)
	k := r.Kentico
	if k == nil || k.Version.Number != "" {
		t.Fatalf("kentico = %+v", k)
	}
	if len(k.Vulnerabilities) != 0 || k.Possible == nil || k.Possible.Count != 2 || k.Possible.FixedIn != "13.0.178" || r.VulnerabilityCounts.Possible != 2 {
		t.Errorf("vulnerabilities = %+v, possible = %+v", k.Vulnerabilities, k.Possible)
	}
	for _, id := range []string{idKenticoLogin, idKenticoInstaller, idKenticoStaging} {
		if findingByID(r, id) != nil {
			t.Errorf("%s reported for a 404", id)
		}
	}
	o.ShowPossible = true
	if r = runScan(t, o); len(r.Kentico.Vulnerabilities) != 2 {
		t.Errorf("--possible lists %+v", r.Kentico.Vulnerabilities)
	}
}

func TestKenticoPortalEngine(t *testing.T) {
	const viewState = `<input type="hidden" name="__VIEWSTATE" value="x" />`
	for name, c := range map[string]struct {
		head string
		want bool
	}{
		"template folder and view state": {`<link href="/CMSTemplates/Lab/style.css" rel="stylesheet" />` + viewState, true},
		"control IDs":                    {`<div id="p_lt_ctl00_menu"></div>`, true},
		"any Web Forms application":      {viewState + `<div id="ctl00_menu"></div>`, false},
		"template folder alone":          {`<link href="/CMSTemplates/Lab/style.css" rel="stylesheet" />`, false},
	} {
		f := newFakeKentico(t, c.head)
		// The login page is Web Forms in every release: it must not count.
		f.routes["/CMSPages/logon.aspx"] = respond(200, "text/html", kenticoLoginHTML)
		o := options(f.URL(), cli.ModeMixed)
		o.DataDir = t.TempDir()
		v := func(cve string, r vulndb.Range) *vulndb.Vuln {
			return &vulndb.Vuln{ID: cve, Title: cve, Kind: vulndb.KindKentico, Slug: vulndb.KenticoSlug, CVE: []string{cve}, Severity: SeverityHigh, Affected: []vulndb.Range{r}}
		}
		if err := vulndb.WriteSource(filepath.Join(o.DataDir, vulndb.CVEFile), &vulndb.SourceFile{Source: vulndb.SourceCVE, UpdatedAt: time.Now(), Format: vulndb.CVEFormat,
			Vulnerabilities: []*vulndb.Vuln{v("CVE-2030-0001", vulndb.Range{To: "13.0.5"}), v("CVE-2030-0002", vulndb.Range{From: "13.0", To: "13.0.9"})}}); err != nil {
			t.Fatal(err)
		}
		r := runScan(t, o)
		product, possible, severity := "Kentico (Xperience 13 or earlier)", 2, ""
		if c.want {
			product, possible, severity = "Kentico 12 or earlier", 1, SeverityMedium
		}
		k := r.Kentico
		if k.Product != product || k.Possible == nil || k.Possible.Count != possible || (len(k.WebForms) > 0) != c.want {
			t.Errorf("%s: product %q, possible %+v, web forms %+v", name, k.Product, k.Possible, k.WebForms)
		}
		if c.want && name == "control IDs" && k.WebForms[0].Value != `id="p_lt_ctl00_menu"` {
			t.Errorf("%s: evidence = %+v", name, k.WebForms)
		}
		if s := findingByID(r, idKenticoSupport); c.want && s != nil && !slices.Equal(s.Evidence, k.WebForms) {
			t.Errorf("%s: the support finding does not say why: %+v", name, s.Evidence)
		}
		if s := findingByID(r, idKenticoSupport); s == nil || severity != "" && s.Severity != severity {
			t.Errorf("%s: support = %+v", name, s)
		}
	}
}

func TestMatchedText(t *testing.T) {
	re := regexp.MustCompile(`/CMSTemplates/|name="__VIEWSTATE"|id="p_lt_`)
	for body, want := range map[string]string{
		`<link href="/CMSTemplates/Lab/a.css" rel="x">`:   "/CMSTemplates/Lab/a.css",
		`<a style="background:url(/CMSTemplates/a.png)">`: "/CMSTemplates/a.png",
		`<input name="__VIEWSTATE" value="secret">`:       `name="__VIEWSTATE"`,
		`<div id="p_lt_zone">`:                            `id="p_lt_zone"`,
		`/CMSTemplates/`:                                  "/CMSTemplates/",
		`<div id="p_lt_`:                                  `id="p_lt_`,
	} {
		if got := matchedText([]byte(body), re.FindStringIndex(body)); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

func TestKenticoHygiene(t *testing.T) {
	f := newFakeKentico(t, `<script src="https://cdn.example.net/a.js?v=1"></script><script src="https://cdn.example.net/ok.js" integrity="sha384-x"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=1"></script><script src="/own.js"></script><link rel="canonical" href="https://other.example.net/" />`)
	home := f.routes["/"]
	f.routes["/"] = func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		home(rec, r)
		maps.Copy(w.Header(), rec.Header())
		w.Header().Add("Set-Cookie", "ASP.NET_SessionId=SECRETVALUE; path=/")
		w.Write(rec.Body.Bytes())
	}
	f.fallback = respond(404, "text/html", `<html><head><title>The resource cannot be found.</title></head><body><h1>Server Error in '/' Application.</h1>
<b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4797.0</body></html>`)
	r := runScan(t, options(f.URL(), cli.ModeMixed))
	entries := func(id string) string {
		if x := findingByID(r, id); x != nil {
			return x.Severity + ": " + x.Title + "\n" + strings.Join(x.Entries, "\n")
		}
		return ""
	}
	if got := entries(idNoIntegrity); !strings.Contains(got, "https://cdn.example.net/a.js") || strings.Count(got, "\n") != 1 {
		t.Errorf("integrity: %q", got)
	}
	if got := entries(idCookieFlags); !strings.HasPrefix(got, "low: ") || !strings.Contains(got, "ASP.NET_SessionId: no HttpOnly, SameSite") || !strings.Contains(got, "CMSPreferredCulture: no HttpOnly, SameSite") || strings.Contains(got, "SECRETVALUE") {
		t.Errorf("cookies: %q", got)
	}
	if got := entries(idVerboseErrors); !strings.HasPrefix(got, "low: ") || !strings.Contains(got, "ASP.NET 4.8.4797.0") {
		t.Errorf("errors: %q", got)
	}
	if got := entries(idKenticoHardening); !strings.Contains(got, "Installer: not found (HTTP 404)") {
		t.Errorf("hardening: %q", got)
	}
	// Plain HTTP has no TLS to test.
	if got := entries(idWeakTLS); got != "" {
		t.Errorf("TLS: %q", got)
	}
}

func TestVerboseError(t *testing.T) {
	const stack = "System.NullReferenceException: Object reference not set\n   at Lab.Page.Load(Object s)\n   at Lab.Page.Run()\n"
	for _, c := range []struct {
		status   int
		body     string
		severity string
	}{
		{500, "<h1>Server Error in '/' Application.</h1><b>Stack Trace:</b><pre>" + stack + "</pre>", SeverityMedium},
		{500, stack, SeverityMedium},
		{200, "<p>How to read a stack trace:</p><pre>" + stack + "</pre>", ""},
		{500, "<h1>Server Error in '/' Application.</h1><h2>Runtime Error</h2>", ""},
		{404, "Not found", ""},
	} {
		res := &httpclient.Response{URL: &url.URL{Scheme: "http", Host: "example.com"}, StatusCode: c.status, Body: []byte(c.body)}
		if _, got := verboseError(res); got != c.severity {
			t.Errorf("%d %q: %q, want %q", c.status, c.body, got, c.severity)
		}
	}
}

func TestKenticoFirewallAndTLS(t *testing.T) {
	f := newFakeKentico(t, "")
	f.routes["/"] = respond(200, "text/html", `<html><body><img src="/CMSPages/GetFile.aspx?guid=1" /><p>Welcome to the lab site, with enough text to be a page.</p></body></html>`,
		"Set-Cookie", "cookiesession1=SECRETVALUE; path=/")
	srv := httptest.NewUnstartedServer(f)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	o := options(srv.URL+"/", cli.ModeMixed)
	o.Insecure = true
	r := runScan(t, o)
	if x := findingByID(r, idFirewall); x == nil || !strings.Contains(x.Title, "FortiWeb") {
		t.Errorf("firewall = %+v", x)
	}
	if x := findingByID(r, idCookieFlags); x == nil || x.Severity != SeverityLow || !slices.Contains(x.Entries, "cookiesession1: no Secure, HttpOnly, SameSite") {
		t.Errorf("cookies = %+v", x)
	}
	if x := findingByID(r, idWeakTLS); x == nil || !strings.HasPrefix(x.Entries[0], "Accepts TLS 1.0") {
		t.Errorf("TLS = %+v", x)
	}
	// Passive mode makes no extra handshake.
	o.DetectionMode = cli.ModePassive
	if x := findingByID(runScan(t, o), idWeakTLS); x != nil {
		t.Errorf("passive: TLS = %+v", x)
	}
}

func TestKenticoPagesChecked(t *testing.T) {
	f := newFakeKentico(t, "")
	f.routes["/CMSPages/logon.aspx"] = respond(403, "text/html", "Forbidden")
	f.routes["/admin"] = redirect(302, "/account/signin")
	f.routes["/CMSPages/Staging/SyncServer.asmx"] = respond(200, "text/html", kenticoStagingHTML)
	r := runScan(t, options(f.URL(), cli.ModeMixed))
	got := map[string]string{}
	for _, p := range r.Kentico.Pages {
		got[strings.TrimPrefix(p.URL, f.URL())] = p.Result
	}
	want := map[string]string{
		"CMSPages/logon.aspx": PageBlocked, "admin": PageRedirected,
		"CMSInstall/install.aspx": PageNotFound, "CMSPages/Staging/SyncServer.asmx": PageFound,
	}
	if !maps.Equal(got, want) || len(r.Kentico.Pages) != len(want) {
		t.Errorf("pages = %+v, want %v", r.Kentico.Pages, want)
	}
	if r = runScan(t, options(f.URL(), cli.ModePassive)); r.Kentico.Pages == nil || len(r.Kentico.Pages) != 0 {
		t.Errorf("passive: pages = %#v", r.Kentico.Pages)
	}
}

func TestKenticoWithoutItsData(t *testing.T) {
	// Data from before cmsrecon kept Kentico records, or none.
	f := newFakeKentico(t, "")
	o := options(f.URL(), cli.ModeMixed)
	o.DataDir = writeData(t)
	r := runScan(t, o)
	if r.Kentico == nil || r.Summary.VulnerabilitiesChecked {
		t.Errorf("kentico = %+v, checked = %v", r.Kentico, r.Summary.VulnerabilitiesChecked)
	}
	if !slices.ContainsFunc(r.Notices, func(n string) bool { return strings.Contains(n, "no Kentico vulnerabilities") }) {
		t.Errorf("notices = %q", r.Notices)
	}
}

func TestKenticoSoft404(t *testing.T) {
	// Every path answers 200 with a page of the site that has a login form.
	f := newFakeKentico(t, "")
	page := `<html><head><script src="/CMSPages/GetResource.ashx?scriptfile=a.js"></script></head><body><p>We could not find that page, sorry.</p>
<form><input type="password" name="p" /></form> Kentico SyncServer Database Setup SQLServer</body></html>`
	f.fallback = respond(200, "text/html", page)
	r := runScan(t, options(f.URL(), cli.ModeMixed))
	if r.Kentico == nil {
		t.Fatal("not detected")
	}
	for _, id := range []string{idKenticoLogin, idKenticoInstaller, idKenticoStaging} {
		if findingByID(r, id) != nil {
			t.Errorf("%s reported for a soft 404", id)
		}
	}
}

func TestKenticoAdminHost(t *testing.T) {
	// The administration of Xperience 13 runs on its own host, whose
	// homepage redirects to the login page; /CMSPages/ itself is a 403.
	f := newFakeWP(t)
	f.fallback = respond(404, "text/html", "<html><body>Not here.</body></html>")
	f.routes["/"] = redirect(302, "/CMSPages/logon.aspx?ReturnUrl=%2f")
	f.routes["/CMSPages/"] = respond(403, "text/html", "Forbidden")
	f.routes["/CMSPages/logon.aspx"] = respond(200, "text/html", kenticoLoginHTML)
	r := runScan(t, options(f.URL(), cli.ModeMixed))
	if r.Status != StatusCompleted || r.Kentico == nil || findingByID(r, idKenticoLogin) == nil {
		t.Fatalf("status = %s, stop = %+v, kentico = %+v, findings = %v", r.Status, r.Stop, r.Kentico, findingIDs(r))
	}
	if r.Target.EffectiveURL != f.URL() {
		t.Errorf("effective URL = %s, want %s", r.Target.EffectiveURL, f.URL())
	}
	// Followed redirects that never settle still end.
	f.routes["/CMSPages/logon.aspx"] = redirect(302, "/CMSPages/logon.aspx?ReturnUrl=%2f")
	if r = runScan(t, options(f.URL(), cli.ModeMixed)); r.Stop == nil || r.Stop.Code != StopRedirect {
		t.Errorf("a redirect loop gave status %s, stop %+v", r.Status, r.Stop)
	}
}

// The homepage of a multilingual site redirects to a page such as
// /el-GR/home/, while Kentico's own pages stay at the root of the
// application.
func TestKenticoLanguageHomepage(t *testing.T) {
	for _, root := range []string{"/", "/portal/"} {
		f := newFakeWP(t)
		f.fallback = respond(404, "text/html", "<html><body>Not here.</body></html>")
		f.routes[root] = redirect(302, root+"el-GR/home/")
		f.routes[root+"el-GR/home/"] = respond(200, "text/html", `<html><head><link href="`+root+`CMSPages/GetResource.ashx?stylesheetname=x" rel="stylesheet"></head>
<body><a href="`+root+`el-GR/news/">News</a><a href="`+root+`el-GR/contact/">Contact</a> The homepage.</body></html>`)
		f.routes[root+"el-GR/news/"] = respond(200, "text/html", "<html><body>News of the lab.</body></html>")
		f.routes[root+"el-GR/contact/"] = respond(200, "text/html", `<html><script src="/js/jquery-1.8.3.min.js"></script></html>`)
		f.routes[root+"CMSPages/logon.aspx"] = respond(200, "text/html", kenticoLoginHTML)
		f.routes[root+"CMSPages/Staging/SyncServer.asmx"] = respond(200, "text/html", kenticoStagingHTML)
		r := runScan(t, options(strings.TrimSuffix(f.URL(), "/")+root, cli.ModeMixed))
		if r.Kentico == nil {
			t.Fatalf("%s: not detected: %+v", root, r.Stop)
		}
		for _, id := range []string{idKenticoLogin, idKenticoStaging} {
			if findingByID(r, id) == nil {
				t.Errorf("%s: no %s; requests: %v", root, id, f.requested())
			}
		}
		if len(r.JSLibraries) != 1 {
			t.Errorf("%s: the pages of the language were not all read: %v", root, f.requested())
		}
	}
}

func TestKenticoFoundByItsLoginPageOnly(t *testing.T) {
	f := newFakeWP(t)
	f.fallback = respond(404, "text/html", "<html><body>Not here.</body></html>")
	f.routes["/"] = respond(200, "text/html", "<html><body>A plain page.</body></html>")
	f.routes["/CMSPages/logon.aspx"] = respond(200, "text/html", kenticoLoginHTML)
	if r := runScan(t, options(f.URL(), cli.ModeMixed)); r.Kentico == nil {
		t.Errorf("stop = %+v", r.Stop)
	}
	// Passive mode guesses no path.
	if r := runScan(t, options(f.URL(), cli.ModePassive)); r.Kentico != nil || r.Stop == nil || r.Stop.Code != StopNotWordPress {
		t.Errorf("passive: kentico = %+v, stop = %+v", r.Kentico, r.Stop)
	}
}

// xperienceAdminHTML is the start of the administration of Xperience by
// Kentico 32.0.2, as its sample site serves it.
const xperienceAdminHTML = `<!DOCTYPE html><html lang="en"><head><meta name="xsrf-header" content="RequestVerificationToken">
<title>Xperience Admin</title><base href="/admin/" />
<script type='systemjs-importmap'>{"imports":{"@kentico/xperience-admin-base":"/admin/adminresources/kentico.xperience.admin.base/entry.kxh.853ce07af685f74746a4.js"}}</script>
</head><body><div id="root"></div></body></html>`

func TestXperienceByKentico(t *testing.T) {
	f := newFakeWP(t)
	f.fallback = respond(404, "text/html", "<html><body>Not here.</body></html>")
	f.routes["/"] = respond(200, "text/html", "<html><body>A plain page.</body></html>")
	f.routes["/admin"] = respond(200, "text/html", xperienceAdminHTML)
	o := options(f.URL(), cli.ModeMixed)
	o.DataDir = kenticoData(t)
	r := runScan(t, o)
	k := r.Kentico
	if k == nil {
		t.Fatalf("not detected: %+v", r.Stop)
	}
	if k.Product != "Xperience by Kentico" || k.Legacy {
		t.Errorf("product %q, legacy %v", k.Product, k.Legacy)
	}
	if x := findingByID(r, idKenticoLogin); x == nil || x.URL != f.URL()+"admin" {
		t.Errorf("login finding = %+v", x)
	}
	if x := findingByID(r, idKenticoSupport); x != nil {
		t.Errorf("the current product is reported as unsupported: %+v", x)
	}
	// Both vulnerabilities of the data end at release 13.
	if len(k.Vulnerabilities) != 0 || k.Possible != nil || !k.VulnerabilitiesChecked {
		t.Errorf("vulnerabilities = %+v, possible = %+v", k.Vulnerabilities, k.Possible)
	}
}

func TestAnotherAdminIsNotKentico(t *testing.T) {
	f := newFakeWP(t)
	f.fallback = respond(404, "text/html", "<html><body>Not here.</body></html>")
	f.routes["/"] = respond(200, "text/html", "<html><body>A plain page.</body></html>")
	f.routes["/admin"] = respond(200, "text/html", `<html><title>Admin</title><form><input type="password"></form></html>`)
	if r := runScan(t, options(f.URL(), cli.ModeMixed)); r.Kentico != nil {
		t.Errorf("kentico = %+v", r.Kentico)
	}
}

func TestKenticoPassiveModeOnlyReadsPages(t *testing.T) {
	f := newFakeKentico(t, "")
	r := runScan(t, options(f.URL(), cli.ModePassive))
	if r.Kentico == nil || len(f.requested()) != 2 {
		t.Errorf("kentico = %+v, requests = %v", r.Kentico, f.requested())
	}
}

func TestWordPressWinsOverKentico(t *testing.T) {
	f := newFakeWP(t).addBaseSite()
	home := f.routes["/"]
	f.routes["/"] = func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "CMSPreferredCulture", Value: "en-US"})
		home(w, r)
	}
	if r := runScan(t, options(f.URL(), cli.ModeMixed)); r.Kentico != nil || !r.WordPress.Detected {
		t.Errorf("kentico = %+v, wordpress = %+v", r.Kentico, r.WordPress)
	}
}

func TestKenticoWeakSignalIsNotEnough(t *testing.T) {
	f := newFakeWP(t)
	f.fallback = respond(404, "text/html", "Not here.")
	f.routes["/"] = respond(200, "text/html", `<html><body><img src="/getattachment/logo.png" /></body></html>`)
	if r := runScan(t, options(f.URL(), cli.ModeMixed)); r.Kentico != nil {
		t.Errorf("kentico = %+v", r.Kentico)
	}
}

func TestKenticoVersion(t *testing.T) {
	tests := []struct {
		generator, number string
		certain           bool
	}{
		{"Kentico 8.2 (build 8.2.41) FREE LICENSE", "8.2.41", true},
		{"Kentico 10.0 (build 10.0.12)", "10.0.12", true},
		{"Kentico 8.0 (build 8.0.0) FREE LICENSE", "8.0.0", false},      // may leave the hotfix out
		{"Kentico CMS 7.0 (build 7.0.4737) FREE LICENSE", "7.0", false}, // a build number, not a hotfix
		{"Kentico CMS", "", false},
		{"WordPress 6.4", "", false},
	}
	for _, tt := range tests {
		n, conf := kenticoGenerator(tt.generator)
		if n != tt.number || (conf >= vulndb.ConfirmedConfidence) != tt.certain {
			t.Errorf("%q = %q, %d%%", tt.generator, n, conf)
		}
	}
}

func TestKenticoSupport(t *testing.T) {
	before := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	after := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ver := func(n string) *Version { return &Version{Number: n, Confidence: 90} }
	tests := []struct {
		name string
		k    *Kentico
		at   time.Time
		want string // severity; "" for no finding
	}{
		{"12", &Kentico{Version: ver("12.0.5")}, before, SeverityMedium},
		{"13 before the end", &Kentico{Version: ver("13.0.219")}, before, SeverityLow},
		{"13 after the end", &Kentico{Version: ver("13.0.219")}, after, SeverityMedium},
		{"13 or earlier before", &Kentico{Legacy: true, Version: &Version{}}, before, SeverityLow},
		{"13 or earlier after", &Kentico{Legacy: true, Version: &Version{}}, after, SeverityMedium},
		{"unknown generation", &Kentico{Version: &Version{}}, after, ""},
		{"Xperience by Kentico", &Kentico{Version: ver("31.0.0")}, after, ""},
	}
	for _, tt := range tests {
		fs := kenticoSupport(tt.k, "http://example.com/", tt.at)
		got := ""
		if len(fs) == 1 {
			got = fs[0].Severity
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q (%+v)", tt.name, got, tt.want, fs)
		}
	}
}
