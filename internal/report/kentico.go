package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/theodoros997/cmsrecon/internal/scan"
)

// possibleNote says what the summary cannot rule out: "nothing serious
// found" would mislead while vulnerabilities may apply. Empty when there
// are none.
func possibleNote(r *scan.Result) string {
	n := r.VulnerabilityCounts.Possible
	if n == 0 {
		return ""
	}
	what := fmt.Sprintf("%d possible vulnerabilities", n)
	if n == 1 {
		what = "1 possible vulnerability"
	}
	if k := r.Kentico; k != nil && k.Possible != nil && k.Number() == "" {
		if sev := severityCounts(k.Possible); sev != "" {
			what += " (" + sev + ")"
		}
		return what + " could not be ruled out, because the Kentico version is unknown: ask the site's owner for the version and hotfix"
	}
	return what + " could not be ruled out"
}

// pageText is what requesting one of Kentico's own pages gave.
func pageText(p scan.KenticoPage) string {
	s := p.Result
	switch p.Result {
	case scan.PageRedirected:
		if p.RedirectsTo != "" {
			s += " to " + p.RedirectsTo
		}
	case scan.PageBlocked:
		s += ": it may exist, but not for this address"
	case scan.PageNotFound:
		if p.Status >= 300 && p.Status < 400 {
			s += ": redirected like an address that does not exist"
		}
	case scan.PageUnclear:
		s += ": it answers, but not as this page usually does"
	}
	if p.Status != 0 {
		s += fmt.Sprintf(" (HTTP %d)", p.Status)
	}
	return s
}

// evidenceText is one sign of something, for a list of them.
func evidenceText(e scan.Evidence) string {
	s := e.Method
	if e.Value != "" && e.Value != e.URL {
		s += ": " + e.Value
	}
	if e.URL != "" {
		s += ", at " + e.URL
	}
	return fmt.Sprintf("%s (%d%%)", s, e.Confidence)
}

// webFormsTitle and webFormsText introduce what shows that a site cannot
// run Xperience 13.
const (
	webFormsTitle = "Why Kentico 12 or earlier"
	webFormsText  = "The pages are built with the Portal Engine or ASPX templates. Xperience 13 removed both for websites, so the site cannot run release 13 or later. This does not say which release it is. What shows it:"
)

// noPagesText says why none of Kentico's pages was looked for.
const noPagesText = "Not checked: passive mode requests no page that the site does not show"

// fixedText is "fixed in ..." for a vulnerability, or "".
func fixedText(v scan.Vulnerability) string {
	switch n := len(v.FixedInEach); {
	case n > 1:
		return "fixed in " + strings.Join(v.FixedInEach[:n-1], ", ") + " or " + v.FixedInEach[n-1] + ", depending on the release"
	case v.FixedIn != "":
		return "fixed in " + v.FixedIn
	case v.Unfixed:
		return "no fix available"
	}
	return ""
}

// vulnGroup is the vulnerabilities whose newest affected release is the
// same.
type vulnGroup struct {
	Title string // empty for a list that is not grouped
	Vulns []scan.Vulnerability
}

const groupsText = "Grouped by the newest Kentico release affected. Once you know the site's release, skip the groups of older ones."

// vulnGroups groups the vulnerabilities of a Kentico site whose version is
// unknown, newest release first. Other lists stay as they are.
func vulnGroups(vs []scan.Vulnerability) []vulnGroup {
	if !slices.ContainsFunc(vs, func(v scan.Vulnerability) bool { return v.NewestMajor > 0 }) {
		return []vulnGroup{{Vulns: vs}}
	}
	vs = slices.Clone(vs)
	slices.SortStableFunc(vs, func(a, b scan.Vulnerability) int {
		if (a.NewestMajor == 0) != (b.NewestMajor == 0) { // without a limit: first
			return cmp.Compare(a.NewestMajor, b.NewestMajor)
		}
		return cmp.Compare(b.NewestMajor, a.NewestMajor)
	})
	var out []vulnGroup
	for i := 0; i < len(vs); {
		n := i
		for n < len(vs) && vs[n].NewestMajor == vs[i].NewestMajor {
			n++
		}
		title := fmt.Sprintf("Up to Kentico %d (%d)", vs[i].NewestMajor, n-i)
		if vs[i].NewestMajor == 0 {
			title = fmt.Sprintf("No newest release given (%d)", n-i)
		}
		out = append(out, vulnGroup{title, vs[i:n]})
		i = n
	}
	return out
}

// affectsText is the affected versions, for a grouped vulnerability.
func affectsText(v scan.Vulnerability) string {
	if v.NewestMajor == 0 || len(v.Affected) == 0 {
		return ""
	}
	return "affects " + strings.Join(v.Affected, ", ")
}
