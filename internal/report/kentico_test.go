package report

import (
	"bytes"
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
