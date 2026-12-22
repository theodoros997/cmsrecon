package report

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/theodoros997/cmsrecon/internal/scan"
)

func kenticoResult() *scan.Result {
	r := &scan.Result{
		SchemaVersion: scan.SchemaVersion, Tool: scan.Tool{Name: "cmsrecon", Version: "dev"},
		Target: scan.Target{URL: "http://example.com/", EffectiveURL: "http://example.com/"}, DetectionMode: "mixed", Status: scan.StatusCompleted,
		VulnerabilityData:   &scan.DataInfo{Sources: []scan.DataSource{{Name: "cve"}}},
		VulnerabilityCounts: scan.VulnCounts{Confirmed: 1, Possible: 4},
		Kentico: &scan.Kentico{
			Product: "Kentico 8", Confidence: 99, VulnerabilitiesChecked: true,
			Version:         &scan.Version{Number: "8.2.5", Confidence: 90},
			Evidence:        []scan.Evidence{{Method: "CMSCsrfCookie cookie", Mode: "passive", URL: "http://example.com/", Confidence: 95}},
			Vulnerabilities: []scan.Vulnerability{{Title: "Kentico open redirect", Verdict: scan.VerdictConfirmed, Severity: "medium", CVE: []string{"CVE-2015-7823"}}},
			Possible:        &scan.PossibleVulns{Count: 4},
		},
	}
	r.Summary = scan.Summarize(r)
	return r
}

func TestKenticoInEveryFormat(t *testing.T) {
	for name, write := range map[string]func(*bytes.Buffer, *scan.Result) error{
		"cli":  func(b *bytes.Buffer, r *scan.Result) error { return WriteCLI(b, r, Options{}) },
		"html": func(b *bytes.Buffer, r *scan.Result) error { return WriteHTML(b, r) },
		"md":   func(b *bytes.Buffer, r *scan.Result) error { return WriteMarkdown(b, r) },
	} {
		var buf bytes.Buffer
		if err := write(&buf, kenticoResult()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := buf.String()
		for _, want := range []string{"Kentico 8", "8.2.5", "CVE-2015-7823", "Possible vulnerabilities: 4"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in\n%s", name, want, out)
			}
		}
		for _, not := range []string{"WordPress version", "WordPress scan", "<h2>WordPress", "## WordPress", "Main theme", "Themes", "Plugins (", "--force"} {
			if strings.Contains(out, not) {
				t.Errorf("%s: a Kentico report has %q", name, not)
			}
		}
	}
	var buf bytes.Buffer
	if err := WriteBrief(&buf, kenticoResult(), Options{}); err != nil || !strings.Contains(buf.String(), "Found: Kentico 8.2.5") {
		t.Errorf("brief: %v\n%s", err, &buf)
	}
}

func TestKenticoUnknownVersionReport(t *testing.T) {
	r := kenticoResult()
	k := r.Kentico
	k.Version = &scan.Version{}
	k.Possible = &scan.PossibleVulns{Count: 3, Critical: 1, High: 1, Listed: true}
	k.Vulnerabilities = []scan.Vulnerability{
		{Title: "Several fixes", Verdict: scan.VerdictPossible, Severity: "critical", NewestMajor: 12,
			Affected: []string{">= 11.0, < 11.0.48", ">= 12.0, < 12.0.15"}, FixedInEach: []string{"10.0.52", "11.0.48", "12.0.15"}},
		{Title: "In seven", Verdict: scan.VerdictPossible, Severity: "high", NewestMajor: 7, Affected: []string{">= 7, < 8.0"}},
		{Title: "In thirteen", Verdict: scan.VerdictPossible, Severity: "medium", NewestMajor: 13, Affected: []string{"<= 13.0.178"}},
	}
	k.Pages = []scan.KenticoPage{
		{Name: "Installer", URL: "http://example.com/CMSInstall/install.aspx", Result: scan.PageNotFound, Status: 404},
		{Name: "Login page", URL: "http://example.com/CMSPages/logon.aspx", Result: scan.PageBlocked, Status: 403},
	}
	r.VulnerabilityCounts = scan.VulnCounts{Possible: 3}
	r.Summary = scan.Summarize(r)
	for name, write := range map[string]func(*bytes.Buffer) error{
		"cli":  func(b *bytes.Buffer) error { return WriteCLI(b, r, Options{}) },
		"html": func(b *bytes.Buffer) error { return WriteHTML(b, r) },
		"md":   func(b *bytes.Buffer) error { return WriteMarkdown(b, r) },
	} {
		var buf bytes.Buffer
		if err := write(&buf); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := buf.String()
		for _, want := range []string{
			"3 possible vulnerabilities (1 critical, 1 high) could not be ruled out",
			"fixed in 10.0.52, 11.0.48 or 12.0.15", "not found (HTTP 404)", "blocked", "(HTTP 403)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in\n%s", name, want, out)
			}
		}
		if a, b, c := strings.Index(out, "Up to Kentico 13 (1)"), strings.Index(out, "Up to Kentico 12 (1)"), strings.Index(out, "Up to Kentico 7 (1)"); a < 0 || b < a || c < b {
			t.Errorf("%s: groups at %d, %d, %d", name, a, b, c)
		}
		if strings.Contains(out, `class="ok">No critical`) || strings.Contains(out, "[+] No critical") {
			t.Errorf("%s: the summary still says all is well", name)
		}
	}
}

func TestKenticoReportsSayHowItWasFound(t *testing.T) {
	r := kenticoResult()
	r.Kentico.WebForms = []scan.Evidence{{Method: "Portal Engine control IDs (p_lt_)", URL: "http://example.com/", Value: "id=p_lt_menu", Confidence: 90}}
	r.InterestingFindings = []scan.Finding{{ID: "robots-txt", Title: "robots.txt found", Severity: "info", Confidence: 100,
		Evidence: []scan.Evidence{{Method: "Direct access", URL: "http://example.com/robots.txt", Confidence: 100}}}}
	var cli, html, md bytes.Buffer
	if err := errors.Join(WriteCLI(&cli, r, Options{}), WriteHTML(&html, r), WriteMarkdown(&md, r)); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*bytes.Buffer{"cli": &cli, "html": &html, "md": &md} {
		out := strings.ReplaceAll(b.String(), `\_`, "_")
		want := []string{webFormsTitle, "Portal Engine control IDs (p_lt_): id=p_lt_menu, at http://example.com/ (90%)"}
		if name != "cli" { // the terminal has it with -v
			want = append(want, "CMSCsrfCookie cookie, at http://example.com/ (95%)", "Direct access, at http://example.com/robots.txt (100%)")
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", name, w, out)
			}
		}
	}
}

func TestKenticoPassiveReportSaysNoPageWasTried(t *testing.T) {
	r := kenticoResult()
	r.DetectionMode = "passive"
	var cli, html, md bytes.Buffer
	if err := errors.Join(WriteCLI(&cli, r, Options{}), WriteHTML(&html, r), WriteMarkdown(&md, r)); err != nil {
		t.Fatal(err)
	}
	for _, b := range []*bytes.Buffer{&cli, &html, &md} {
		if !strings.Contains(b.String(), noPagesText) {
			t.Errorf("no word about the pages in\n%s", b)
		}
	}
}

func TestKenticoJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, kenticoResult()); err != nil {
		t.Fatal(err)
	}
	r, err := ReadJSON(buf.Bytes())
	if err != nil || r.Kentico == nil || r.Kentico.Number() != "8.2.5" || len(r.Kentico.Vulnerabilities) != 1 {
		t.Errorf("read back: %v, %+v", err, r)
	}
}

func TestKenticoNotChecked(t *testing.T) {
	r := kenticoResult()
	r.Kentico.VulnerabilitiesChecked, r.Kentico.Vulnerabilities, r.Kentico.Possible = false, nil, nil
	r.VulnerabilityCounts, r.Summary = scan.VulnCounts{}, nil
	r.Summary = scan.Summarize(r)
	var buf bytes.Buffer
	if err := WriteCLI(&buf, r, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "no Kentico vulnerability data") || strings.Contains(buf.String(), "None matched") {
		t.Errorf("report:\n%s", &buf)
	}
}
