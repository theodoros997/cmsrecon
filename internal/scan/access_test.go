package scan

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theodoros997/cmsrecon/internal/cli"
	"github.com/theodoros997/cmsrecon/internal/vulndb"
)

// TestVulnerabilityAccess: each vulnerability says whether the attack
// needs an account and of which role, the summary lists what anyone can
// reach first, and a Subscriber requirement is flagged as open to anyone
// when the site lets anyone register.
func TestVulnerabilityAccess(t *testing.T) {
	dir := t.TempDir()
	upTo := func(v string) []vulndb.Range { return []vulndb.Range{{To: v, ToInclusive: true}} }
	wf := &vulndb.SourceFile{Source: vulndb.SourceWordfence, UpdatedAt: time.Now().UTC(), Vulnerabilities: []*vulndb.Vuln{
		{ID: "a", Title: "Contact Form 7 <= 5.3.1 - Authenticated (Contributor+) Local File Inclusion", Kind: vulndb.KindPlugin, Slug: "contact-form-7",
			Affected: upTo("5.3.1"), Fixed: []string{"5.3.2"}, CVE: []string{"CVE-2030-0001"}, Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
		{ID: "b", Title: "Contact Form 7 <= 5.3.1 - Unrestricted File Upload", Kind: vulndb.KindPlugin, Slug: "contact-form-7",
			Affected: upTo("5.3.1"), Fixed: []string{"5.3.2"}, CVE: []string{"CVE-2030-0002"}, Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		{ID: "c", Title: "Contact Form 7 <= 5.3.1 - Authenticated (Subscriber+) Settings Update", Kind: vulndb.KindPlugin, Slug: "contact-form-7",
			Affected: upTo("5.3.1"), Fixed: []string{"5.3.2"}, CVE: []string{"CVE-2030-0003"}, Severity: "high"},
		{ID: "d", Title: "Contact Form 7 <= 5.3.1 - Authenticated (Administrator+) Stored Cross-Site Scripting", Kind: vulndb.KindPlugin, Slug: "contact-form-7",
			Affected: upTo("5.3.1"), Fixed: []string{"5.3.2"}, CVE: []string{"CVE-2030-0004"}, Severity: "high"},
		{ID: "e", Title: "Akismet <= 9.0 - Unauthenticated Stored XSS", Kind: vulndb.KindPlugin, Slug: "akismet", Affected: upTo("9.0"), Fixed: []string{"9.1"}, Severity: "medium"},
		{ID: "f", Title: "Akismet <= 9.0 - Authenticated (Author+) SQL Injection", Kind: vulndb.KindPlugin, Slug: "akismet", Affected: upTo("9.0"), Fixed: []string{"9.1"}, Severity: "high"},
	}}
	if err := vulndb.WriteSource(filepath.Join(dir, vulndb.WordfenceFile), wf); err != nil {
		t.Fatal(err)
	}

	scanSite := func(openRegistration bool) *Result {
		f := newFakeWP(t).addComponentSite()
		if openRegistration {
			f.routes["/wp-login.php?action=register"] = respond(200, "text/html", `<form name="registerform" id="registerform" action="wp-login.php?action=register" method="post">`)
		}
		o := options(f.URL(), cli.ModeMixed)
		o.DataDir = dir
		o.PluginsList = []string{"akismet"} // its folder answers 403: installed, version unknown
		return runScan(t, o)
	}

	r := scanSite(false)
	cf7 := pluginBySlug(r, "contact-form-7")
	if cf7 == nil || len(cf7.Vulnerabilities) != 4 {
		t.Fatalf("contact-form-7 = %+v", cf7)
	}
	access := map[string]string{}
	for _, v := range cf7.Vulnerabilities {
		access[v.CVE[0]] = v.Access.Text()
	}
	for cve, want := range map[string]string{
		"CVE-2030-0001": "needs a Contributor account or higher",
		"CVE-2030-0002": "no account needed",
		"CVE-2030-0003": "needs a Subscriber account or higher",
		"CVE-2030-0004": "needs an Administrator account",
	} {
		if access[cve] != want {
			t.Errorf("%s: access = %q, want %q", cve, access[cve], want)
		}
	}
	// Same severity: what anyone can reach comes first in the summary,
	// what needs an administrator last.
	var order []string
	for _, k := range r.Summary.Risks {
		if k.Kind == "vulnerability" && strings.HasPrefix(k.Component, "plugin contact-form-7") {
			order = append(order, k.CVE[0]+" "+k.Access)
		}
	}
	want := []string{"CVE-2030-0002 no account needed", "CVE-2030-0001 needs Contributor+", "CVE-2030-0003 needs Subscriber+", "CVE-2030-0004 needs Administrator"}
	if strings.Join(order, "; ") != strings.Join(want, "; ") {
		t.Errorf("summary order =\n%v\nwant\n%v", order, want)
	}
	if line := r.Summary.Risks[0].Line(); !strings.Contains(line, "(confirmed, no account needed, CVE-2030-0002)") {
		t.Errorf("summary line = %q", line)
	}
	// Akismet's version is unknown: its vulnerabilities are summed up,
	// with how many need no account.
	if ak := pluginBySlug(r, "akismet"); ak == nil || ak.Possible == nil || ak.Possible.Count != 2 || ak.Possible.NoAuth != 1 {
		t.Errorf("akismet possible = %+v", ak)
	}
	for _, l := range r.JSLibraries {
		for _, v := range l.Vulnerabilities {
			if v.Access != nil {
				t.Errorf("a library's vulnerability has no account to speak of: %+v", v.Access)
			}
		}
	}

	// With open registration, anyone can get the Subscriber account.
	r = scanSite(true)
	if findingByID(r, idRegistration) == nil {
		t.Fatal("registration was not found open")
	}
	for _, v := range pluginBySlug(r, "contact-form-7").Vulnerabilities {
		open := v.Access != nil && v.Access.OpenRegistration
		if open != (v.CVE[0] == "CVE-2030-0003") {
			t.Errorf("%s: open registration = %v", v.CVE[0], open)
		}
		if v.CVE[0] == "CVE-2030-0003" && !strings.Contains(v.Access.Text(), "registration is open on this site") {
			t.Errorf("access = %q", v.Access.Text())
		}
	}
	// It now ranks right after the one that needs no account.
	var second string
	n := 0
	for _, k := range r.Summary.Risks {
		if k.Kind == "vulnerability" && strings.HasPrefix(k.Component, "plugin contact-form-7") {
			if n++; n == 2 {
				second = k.CVE[0]
			}
		}
	}
	if second != "CVE-2030-0003" {
		t.Errorf("with open registration the Subscriber vulnerability should come second, got %s", second)
	}
}
