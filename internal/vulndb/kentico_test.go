package vulndb

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// kenticoRecord parses a real CVE List record from testdata.
func kenticoRecord(t *testing.T, cve string) *Vuln {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "kentico", cve+".json"))
	if err != nil {
		t.Fatal(err)
	}
	vs := ParseCVERecord(data)
	if len(vs) != 1 || vs[0].Kind != KindKentico || vs[0].Slug != KenticoSlug {
		t.Fatalf("%s: got %+v, want one Kentico vulnerability", cve, vs)
	}
	return vs[0]
}

func TestKenticoRecords(t *testing.T) {
	tests := []struct {
		cve     string
		in, out []string
		fixed   []string
	}{
		{"CVE-2017-17736", []string{"9.0.50", "10.0.0", "10.0.47"}, []string{"8.2.41", "9.0.51", "10.0.48", "11.0.0"}, []string{"9.0.51", "10.0.48"}},
		{"CVE-2019-10068", []string{"9.0.51", "10.0.51", "11.0.47", "12.0.14"}, []string{"8.2", "10.0.52", "11.0.48", "12.0.15", "13.0.1"}, []string{"10.0.52", "11.0.48", "12.0.15"}},
		{"CVE-2018-7046", []string{"9.0.1", "10.0.52", "11.0.48"}, []string{"8.2.41", "12.0.0"}, nil},
		{"CVE-2015-7823", []string{"8.2", "8.2.41"}, []string{"8.1", "8.2.42", "9.0"}, nil},
		{"CVE-2015-7822", []string{"8.2", "8.2.10"}, []string{"8.1", "8.3", "9.0"}, nil},
		{"CVE-2019-6242", []string{"10.0.42"}, []string{"10.0.41", "10.0.43"}, nil},
		{"CVE-2022-32387", []string{"12.0.5", "13.0.65"}, []string{"13.0.66"}, []string{"13.0.66"}},
		{"CVE-2024-12907", []string{"7", "7.0.75"}, []string{"6.0", "8.0"}, nil},
		{"CVE-2021-43991", []string{"13.0.0", "13.0.42"}, []string{"12.0.9", "13.0.43"}, []string{"13.0.43"}},
		{"CVE-2025-2746", []string{"13.0.172"}, []string{"13.0.173", "31.0.0"}, nil},
		// These two give one version, but mean every version up to it.
		{"CVE-2025-2878", []string{"13.0.10", "13.0.178"}, []string{"13.0.179"}, nil},
		{"CVE-2025-5591", []string{"13.0.10", "13.0.167"}, []string{"12.0.9", "13.0.168"}, nil},
	}
	for _, tt := range tests {
		v := kenticoRecord(t, tt.cve)
		for _, x := range tt.in {
			if !AnyContains(v.Affected, x) {
				t.Errorf("%s: %s is not in %v", tt.cve, x, rangeStrings(v.Affected))
			}
		}
		for _, x := range tt.out {
			if AnyContains(v.Affected, x) {
				t.Errorf("%s: %s is in %v", tt.cve, x, rangeStrings(v.Affected))
			}
		}
		if !slices.Equal(v.Fixed, tt.fixed) {
			t.Errorf("%s: fixed = %v, want %v", tt.cve, v.Fixed, tt.fixed)
		}
	}
}

func TestMatchKenticoUnknownVersion(t *testing.T) {
	want := map[string]struct {
		newest int
		each   []string
	}{
		"CVE-2019-10068": {12, []string{"10.0.52", "11.0.48", "12.0.15"}},
		"CVE-2018-7046":  {11, nil}, // "before 12.0"
		"CVE-2015-7823":  {8, nil},
		"CVE-2024-12907": {7, nil},
		"CVE-2025-2746":  {13, nil},
	}
	src := &SourceFile{Source: SourceCVE}
	for cve := range want {
		src.Vulnerabilities = append(src.Vulnerabilities, kenticoRecord(t, cve))
	}
	db := New(src)
	ms := MatchKentico(db, Detected{})
	if len(ms) != len(want) {
		t.Fatalf("%d matches, want %d", len(ms), len(want))
	}
	for _, m := range ms {
		w := want[m.Advisory.CVE[0]]
		if m.NewestMajor != w.newest || !slices.Equal(m.FixedInEach, w.each) || w.each != nil && m.FixedIn != "" {
			t.Errorf("%s: newest %d, fixed in %v and %q", m.Advisory.CVE[0], m.NewestMajor, m.FixedInEach, m.FixedIn)
		}
	}
	if got := newestMajor([]Range{{To: "13.0.5"}, {From: "28.0"}}); got != 0 {
		t.Errorf("without a limit: %d", got)
	}
}

func TestWithoutLegacyKentico(t *testing.T) {
	match := func(ranges ...Range) Match {
		return Match{Advisory: &Advisory{Sources: []SourceRanges{{Affected: ranges}}}}
	}
	ms := []Match{
		match(Range{To: "13.0.178", ToInclusive: true}),
		match(Range{From: "12.0", To: "14.0"}),
		match(Range{From: "13.0", To: "13.0.5"}, Range{From: "28.0", To: "30.1"}),
		match(Range{}),
	}
	if got := WithoutLegacyKentico(ms); len(got) != 2 {
		t.Errorf("%d kept, want the one about 28-30 and the one without a limit", len(got))
	}
}

func TestKenticoRecordsAreCompleted(t *testing.T) {
	if v := kenticoRecord(t, "CVE-2017-17736"); v.CVSS != 9.8 || v.Severity != "critical" || v.CVSSVector == "" {
		t.Errorf("score = %v %q %q", v.CVSS, v.Severity, v.CVSSVector)
	}
	for cve, disputed := range map[string]bool{"CVE-2018-7046": true, "CVE-2019-6242": true, "CVE-2019-10068": false} {
		if v := kenticoRecord(t, cve); strings.HasPrefix(v.Title, "Disputed by Kentico: ") != disputed {
			t.Errorf("%s: title %q", cve, v.Title)
		}
	}
}

func TestKenticoRecordsOfOtherProducts(t *testing.T) {
	rec := `{"cveMetadata":{"cveId":"CVE-2030-1","state":"PUBLISHED"},"containers":{"cna":{
"descriptions":[{"lang":"en","value":"Acme Importer before 2.0 for Kentico has XSS."}],
"affected":[{"vendor":"Acme","product":"Importer","versions":[{"version":"0","status":"affected","lessThan":"2.0"}]}]}}}`
	if vs := ParseCVERecord([]byte(rec)); len(vs) != 0 {
		t.Errorf("an add-on's record gave %+v", vs[0])
	}
}

func TestMatchKentico(t *testing.T) {
	db := New(&SourceFile{Source: SourceCVE, Vulnerabilities: []*Vuln{
		kenticoRecord(t, "CVE-2017-17736"), kenticoRecord(t, "CVE-2022-32387"), kenticoRecord(t, "CVE-2025-2746"),
	}})
	verdicts := func(d Detected) map[string]string {
		out := map[string]string{}
		for _, m := range MatchKentico(db, d) {
			out[m.Advisory.CVE[0]] = m.Verdict
			if m.Verdict == VerdictLikely && m.Note == "" {
				t.Errorf("%s is likely without a note", m.Advisory.CVE[0])
			}
		}
		return out
	}
	check := func(name string, got, want map[string]string) {
		if len(got) != len(want) {
			t.Errorf("%s: %v, want %v", name, got, want)
			return
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %v, want %v", name, got, want)
			}
		}
	}
	check("exact version", verdicts(Detected{Version: "13.0.65", Confidence: 90}),
		map[string]string{"CVE-2022-32387": VerdictConfirmed, "CVE-2025-2746": VerdictConfirmed})
	// 13.0.66 as the fix says little about Kentico 10.
	check("older major version", verdicts(Detected{Version: "10.0.40", Confidence: 90}),
		map[string]string{"CVE-2017-17736": VerdictConfirmed, "CVE-2022-32387": VerdictLikely, "CVE-2025-2746": VerdictLikely})
	check("unknown version", verdicts(Detected{}),
		map[string]string{"CVE-2017-17736": VerdictPossible, "CVE-2022-32387": VerdictPossible, "CVE-2025-2746": VerdictPossible})
	check("patched", verdicts(Detected{Version: "13.0.219", Confidence: 90}), map[string]string{})
}
