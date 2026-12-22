package vulndb

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Kentico (Kentico CMS, Kentico Xperience and Xperience by Kentico) is
// stored as one piece of software.
const (
	KindKentico = "kentico"
	KenticoSlug = "kentico"
)

var (
	// The start of a MITRE description about Kentico itself, for records
	// that name no product.
	kenticoDescRe = regexp.MustCompile(`(?i)\bin kentico\b|^kentico\b|\bkentico(?:\s+(?:cms|xperience))*\s+(?:before\s+)?v?\d`)

	// "9.0 before 9.0.51", "12.0.x before 12.0.15": one range per branch.
	kenticoBranchRe = regexp.MustCompile(`(?i)\bv?(\d+(?:\.\d+)*)(?:\.x)?\s+before\s+v?(\d+(?:\.\d+)+)`)
	// "9 through 11", "8.2 through 8.2.41".
	kenticoThroughRe = regexp.MustCompile(`(?i)\bv?(\d+(?:\.\d+)*)\s+through\s+v?(\d+(?:\.\d+)*)`)
	// "and 9.x versions".
	kenticoAllRe = regexp.MustCompile(`(?i)\b(\d+)\.x\s+versions`)
	// "Kentico v10.0.42", "Kentico CMS 5.5 R2".
	kenticoSingleRe = regexp.MustCompile(`(?i)\bkentico(?:\s+(?:cms|xperience))*\s+(?:version\s+)?v?(\d+(?:\.\d+)*)`)
)

// kenticoScores are NVD's CVSS scores of the older Kentico records, which
// have none in the CVE List: without them CVE-2017-17736, which lets
// anyone become administrator, would be listed as unrated.
var kenticoScores = map[string]struct {
	score  float64
	vector string
}{
	"CVE-2015-7822":  {5, "AV:N/AC:L/Au:N/C:N/I:P/A:N"},
	"CVE-2015-7823":  {5.8, "AV:N/AC:M/Au:N/C:P/I:P/A:N"},
	"CVE-2017-17736": {9.8, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	"CVE-2018-5282":  {7.8, "CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
	"CVE-2018-6842":  {5.4, "CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"},
	"CVE-2018-6843":  {7.2, "CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
	"CVE-2018-7046":  {7.2, "CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
	"CVE-2018-7205":  {4.8, "CVSS:3.0/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N"},
	"CVE-2018-19453": {8.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
	"CVE-2019-6242":  {7.2, "CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
	"CVE-2019-12102": {9.1, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
	"CVE-2019-19493": {5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"},
	"CVE-2020-24794": {6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
	"CVE-2021-27581": {9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	"CVE-2021-46163": {6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
	"CVE-2022-32387": {7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
}

// kenticoDisputedRe finds MITRE's note that Kentico does not agree.
var kenticoDisputedRe = regexp.MustCompile(`(?i)\bvendor (?:disputes|considers this|has responded)`)

// completeKentico adds what a Kentico record lacks: a score, and in the
// title that the vendor disputes it.
func (v *Vuln) completeKentico(desc string) {
	if s, ok := kenticoScores[v.ID]; ok && v.CVSS == 0 {
		v.CVSS, v.CVSSVector, v.Severity = s.score, s.vector, SeverityFromScore(s.score)
	}
	if kenticoDisputedRe.MatchString(desc) {
		v.Title = "Disputed by Kentico: " + v.Title
	}
}

// aboutKentico reports whether the record is about Kentico: its vendor or
// product says so or, when it names no product, its description does.
func (c *cveContainer) aboutKentico(desc string) bool {
	named := false
	for _, a := range c.Affected {
		if strings.Contains(strings.ToLower(a.Vendor+" "+a.Product), "kentico") {
			return true
		}
		named = named || !openBound(a.Product)
	}
	return !named && kenticoDescRe.MatchString(desc)
}

// kenticoRanges returns the affected ranges and fixed versions of a
// Kentico record. Kentico fixes each major version with its own hotfixes,
// so a description can give a range per branch; and a record that gives a
// single version often means every version up to it, which only its
// description says.
func (c *cveContainer) kenticoRanges(desc string) ([]Range, []string) {
	structured, fixed := c.ranges(KindCore, KenticoSlug, "")
	single := len(structured) == 1 && structured[0].From != "" && structured[0].From == structured[0].To
	if len(structured) > 0 && !single {
		return structured, fixed
	}
	if out, fix := kenticoDescRanges(desc); len(out) > 0 {
		// "Kentico Xperience 13 is vulnerable" with 13.0.167 as the
		// version: 13 up to that hotfix.
		if single && len(out) == 1 && len(fix) == 0 && strings.Count(structured[0].To, ".") > 1 && out[0].Contains(structured[0].To) {
			out[0].To, out[0].ToInclusive = structured[0].To, true
		}
		return out, fix
	}
	if single {
		return []Range{kenticoRelease(structured[0].From)}, nil
	}
	return nil, nil
}

func kenticoDescRanges(desc string) ([]Range, []string) {
	var out []Range
	var fixed []string
	for _, m := range kenticoBranchRe.FindAllStringSubmatch(desc, -1) {
		out = append(out, Range{From: m[1], FromInclusive: true, To: m[2]})
		fixed = appendUnique(fixed, m[2])
	}
	for _, m := range kenticoThroughRe.FindAllStringSubmatch(desc, -1) {
		r := kenticoRelease(m[2])
		r.From, r.FromInclusive = m[1], true
		out = append(out, r)
	}
	for _, m := range kenticoAllRe.FindAllStringSubmatch(desc, -1) {
		out = append(out, kenticoRelease(m[1]))
	}
	if len(out) == 0 {
		if r, fix, ok := descriptionRange(desc); ok {
			out = append(out, r)
			if fix != "" {
				fixed = append(fixed, fix)
			}
		}
	}
	if len(out) == 0 {
		if m := kenticoSingleRe.FindStringSubmatch(desc); m != nil {
			out = append(out, kenticoRelease(m[1]))
		}
	}
	sort.Slice(fixed, func(i, j int) bool { return Compare(fixed[i], fixed[j]) < 0 })
	return out, fixed
}

// kenticoRelease is the range a version in a record stands for: 8.2 is
// 8.2 with any hotfix, 11 and 11.0 are every 11.0.x (since version 9
// there are no minor releases), and 10.0.42 is that hotfix alone.
func kenticoRelease(v string) Range {
	parts := strings.Split(v, ".")
	r := Range{From: v, FromInclusive: true}
	major, _ := strconv.Atoi(parts[0])
	switch {
	case len(parts) > 2:
		r.To, r.ToInclusive = v, true
	case len(parts) == 1 || major >= 9:
		r.To = strconv.Itoa(major+1) + ".0"
	default:
		minor, _ := strconv.Atoi(parts[1])
		r.To = parts[0] + "." + strconv.Itoa(minor+1)
	}
	return r
}

// MatchKentico matches a detected Kentico version. With an unknown
// version every match is only possible. Most records give no lower bound
// ("before 13.0.66"): for an older major version, which had hotfixes of
// its own, such a match is at most likely.
func MatchKentico(db *DB, d Detected) []Match {
	ms := db.Match(KindKentico, KenticoSlug, d)
	v := Normalize(d.Version)
	for i := range ms {
		m := &ms[i]
		if v == "" {
			m.Verdict, m.Note = VerdictPossible, ""
			m.NewestMajor = newestMajor(m.Advisory.Sources[0].Affected)
			if len(m.Advisory.Fixed) > 1 {
				m.FixedIn, m.FixedInEach = "", slices.Clone(m.Advisory.Fixed)
				slices.SortFunc(m.FixedInEach, Compare)
			}
			continue
		}
		if m.Verdict != VerdictConfirmed {
			continue
		}
		for _, r := range m.Advisory.Sources[0].Affected {
			if r.Contains(v) && r.From == "" && r.To != "" && major(r.To) > major(v) {
				m.Verdict = VerdictLikely
				m.Note = "The record only names a Kentico " + strconv.Itoa(major(r.To)) + " release as the limit: check whether Kentico " + strconv.Itoa(major(v)) + " is affected"
			}
		}
	}
	SortMatches(ms)
	return ms
}

// WithoutLegacyKentico leaves out the matches that only concern release 13
// and earlier, for a site that is known to run Xperience by Kentico (22 and
// later) in an unknown version.
func WithoutLegacyKentico(ms []Match) []Match {
	return slices.DeleteFunc(ms, func(m Match) bool {
		return !slices.ContainsFunc(m.Advisory.Sources[0].Affected, func(r Range) bool {
			return r.To == "" || major(r.To) > 14
		})
	})
}

// KenticoUpTo leaves out the matches that only concern releases newer than
// a major version, for a site that is known to run that one or an older one.
func KenticoUpTo(ms []Match, newest int) []Match {
	return slices.DeleteFunc(ms, func(m Match) bool {
		return !slices.ContainsFunc(m.Advisory.Sources[0].Affected, func(r Range) bool {
			return r.From == "" || major(r.From) <= newest
		})
	})
}

// newestMajor is the newest major version the ranges reach, or 0 when one
// of them has no upper bound.
func newestMajor(ranges []Range) int {
	newest := 0
	for _, r := range ranges {
		if r.To == "" {
			return 0
		}
		m := major(r.To)
		if !r.ToInclusive && Compare(r.To, strconv.Itoa(m)) <= 0 {
			m-- // "before 14.0" ends in 13
		}
		newest = max(newest, m)
	}
	return newest
}

func major(v string) int {
	n, _ := strconv.Atoi(strings.SplitN(Normalize(v), ".", 2)[0])
	return n
}
