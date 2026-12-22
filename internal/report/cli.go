package report

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/theodoros997/cmsrecon/internal/scan"
	"github.com/theodoros997/cmsrecon/internal/vulndb"
)

// Options controls the CLI report.
type Options struct {
	Color   bool // use ANSI colours
	Verbose bool // show how each finding was detected
}

// ANSI styles.
const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[2m"
	red     = "\x1b[31m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	blue    = "\x1b[34m"
	magenta = "\x1b[35m"
	cyan    = "\x1b[36m"
)

var severityStyle = map[string]string{
	scan.SeverityCritical: bold + magenta,
	scan.SeverityHigh:     bold + red,
	scan.SeverityMedium:   yellow,
	scan.SeverityLow:      cyan,
	scan.SeverityInfo:     blue,
}

type printer struct {
	w   io.Writer
	o   Options
	err error
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

func (p *printer) style(style, s string) string {
	if !p.o.Color || style == "" {
		return s
	}
	return style + s + reset
}

func (p *printer) good(format string, args ...any) {
	p.printf("%s %s\n", p.style(green, "[+]"), fmt.Sprintf(format, args...))
}

func (p *printer) info(format string, args ...any) {
	p.printf("%s %s\n", p.style(blue, "[i]"), fmt.Sprintf(format, args...))
}

func (p *printer) bad(format string, args ...any) {
	p.printf("%s %s\n", p.style(red, "[!]"), fmt.Sprintf(format, args...))
}

// detail prints an indented line under an item.
func (p *printer) detail(format string, args ...any) {
	p.printf("    %s %s\n", p.style(dim, "|"), fmt.Sprintf(format, args...))
}

func (p *printer) heading(s string) {
	p.printf("\n%s\n", p.style(bold, s))
}

// requestsText counts the requests, and those that answered "not found":
// the part of a scan that a site's logs show as probing.
func requestsText(st scan.Stats) string {
	s := plural(int(st.Requests), "request")
	if st.NotFound > 0 {
		s += fmt.Sprintf(" (%d answered \"not found\")", st.NotFound)
	}
	return s
}

// WriteCLI writes a human-readable report.
func WriteCLI(w io.Writer, r *scan.Result, o Options) error {
	p := &printer{w: w, o: o}

	p.printf("%s %s - WordPress and Kentico reconnaissance for authorized security assessments\n\n", p.style(bold, r.Tool.Name), r.Tool.Version)
	p.good("URL: %s", r.Target.URL)
	if r.Target.EffectiveURL != r.Target.URL {
		p.good("Effective URL: %s", r.Target.EffectiveURL)
	}
	p.good("Started: %s", r.StartedAt.Format("2006-01-02 15:04:05 MST"))
	p.good("Detection mode: %s", r.DetectionMode)
	for _, red := range r.Target.Redirects {
		p.info("Redirect: %s -> %s (HTTP %d, %s)", red.From, red.To, red.Status, redirectState(red))
	}
	if r.WebServer != nil && r.WebServer.Header != "" {
		p.good("Web server: %s", r.WebServer.Header)
	}
	if k := r.Kentico; k != nil {
		p.good("%s detected (confidence %d%%)", k.Product, k.Confidence)
		if len(k.WebForms) > 0 {
			p.detail("%s: %s", webFormsTitle, webFormsText)
			for _, e := range k.WebForms {
				p.detail("  - %s", evidenceText(e))
			}
		}
		if o.Verbose {
			p.evidence("Found by", "", k.Evidence)
		}
	} else if wp := r.WordPress; wp != nil {
		switch {
		case wp.Detected:
			p.good("WordPress detected")
		case r.Stop == nil:
			// Only --force lets a scan go on without WordPress; when it
			// stops, the stop message says why.
			p.bad("WordPress not detected; scanning anyway because of --force")
		}
		if o.Verbose {
			p.evidence("Found by", "", wp.Evidence)
			if wp.ContentURL != "" {
				p.detail("Content directory: %s", wp.ContentURL)
			}
		}
	}
	for _, n := range r.Notices {
		p.info("%s", n)
	}

	if r.Stop != nil {
		p.printf("\n")
		p.bad("%s %s", p.style(bold+red, "Scan stopped:"), r.Stop.Message)
		if r.Stop.Hint != "" {
			p.detail("%s", r.Stop.Hint)
		}
	}

	completed := r.Status == scan.StatusCompleted
	if len(r.InterestingFindings) > 0 || completed {
		p.findings(r.InterestingFindings)
	}
	if k := r.Kentico; k != nil {
		if k.Version != nil {
			p.version("Kentico version", k.Version, k.Vulnerabilities, k.Possible)
		}
		p.kenticoPages(k, r.DetectionMode)
	} else {
		if r.Version != nil {
			p.version("WordPress version", r.Version, r.CoreVulnerabilities, r.CorePossible)
		}
		if completed || r.MainTheme != nil {
			p.theme(r)
		}
		if completed || len(r.Themes) > 0 {
			p.themes(r.Themes)
		}
		if completed || len(r.Plugins) > 0 {
			p.plugins(r.Plugins)
		}
	}
	if completed || len(r.JSLibraries) > 0 {
		p.jsLibraries(r.JSLibraries)
	}
	if len(r.Users) > 0 {
		p.users(r.Users)
	}
	if len(r.Timthumbs) > 0 {
		p.timthumbs(r.Timthumbs)
	}
	if len(r.Media) > 0 {
		p.media(r.Media)
	}
	if completed || r.Status == scan.StatusInterrupted || r.Status == scan.StatusTimedOut || r.Status == scan.StatusBlocked {
		p.vulnSummary(r)
		p.summary(r)
	}
	p.errors(r.Errors, r.Stats.FailedRequests)

	p.printf("\n")
	switch r.Status {
	case scan.StatusInterrupted:
		p.bad("Scan interrupted: the results above are partial")
	case scan.StatusTimedOut:
		p.bad("Scan stopped at --max-scan-duration: the results above are partial")
	case scan.StatusBlocked:
		p.bad("Scan stopped: the target kept failing or refusing requests, so the results above are partial (see the notices)")
	}
	p.good("Finished in %s: %s, %s sent, %s received",
		formatSeconds(r.Stats.ElapsedSeconds), requestsText(r.Stats),
		formatBytes(r.Stats.BytesSent), formatBytes(r.Stats.BytesReceived))
	return p.err
}

func redirectState(r scan.Redirect) string {
	switch r.Reason {
	case scan.RedirectInScope:
		return "followed: in scope"
	case scan.RedirectFollowFlag:
		return "followed: --follow-redirect"
	case scan.RedirectOutOfScope:
		return "not followed: out of scope"
	}
	if r.Followed {
		return "followed"
	}
	return "not followed"
}

func (p *printer) findings(fs []scan.Finding) {
	p.heading(fmt.Sprintf("Interesting findings (%d)", len(fs)))
	if len(fs) == 0 {
		p.info("None")
		return
	}
	for i, f := range fs {
		if i > 0 {
			p.printf("\n")
		}
		label := p.style(severityStyle[f.Severity], fmt.Sprintf("%-8s", strings.ToUpper(f.Severity)))
		switch f.Severity {
		case scan.SeverityMedium, scan.SeverityHigh, scan.SeverityCritical:
			p.bad("%s %s", label, f.Title)
		default:
			p.good("%s %s", label, f.Title)
		}
		if f.URL != "" {
			p.detail("%s", f.URL)
		}
		for _, e := range f.Entries {
			p.detail("%s", e)
		}
		if f.Confidence < 100 {
			p.detail("Confidence: %d%%", f.Confidence)
		}
		if p.o.Verbose {
			for _, ref := range f.References {
				p.detail("Reference: %s", ref)
			}
			p.evidence("Found by", "", f.Evidence)
		}
	}
}

// evidence lists how something was detected (verbose mode) under a label
// such as "Found by", indented by indent.
func (p *printer) evidence(label, indent string, ev []scan.Evidence) {
	if len(ev) == 0 {
		return
	}
	p.detail("%s%s:", indent, label)
	for _, e := range ev {
		line := fmt.Sprintf("%s  - %s (%s, %d%%)", indent, e.Method, e.Mode, e.Confidence)
		if e.Value != "" {
			line += ": " + e.Value
		}
		p.detail("%s", line)
		if e.URL != "" && e.URL != e.Value {
			p.detail("%s    at %s", indent, p.style(dim, e.URL))
		}
	}
}

func (p *printer) version(title string, v *scan.Version, vulns []scan.Vulnerability, possible *scan.PossibleVulns) {
	p.heading(title)
	switch {
	case v.Number != "" && hasStrongVulns(vulns):
		p.bad("%s (confidence %d%%)", p.style(bold, v.Number), v.Confidence)
	case v.Number != "":
		p.good("%s (confidence %d%%)", p.style(bold, v.Number), v.Confidence)
	case len(v.Candidates) > 0:
		c := v.Candidates[0]
		p.info("Unknown: the best guess, %s, has only %d%% confidence (below %d%%)", c.Number, c.Confidence, scan.MinVersionConfidence)
	default:
		p.info("Unknown: no version signal found")
	}
	if l := latestText(v); l != "" {
		p.detail("%s", l)
	}
	p.vulns(vulns, possible, v, "")
	if p.o.Verbose {
		if len(v.Candidates) > 1 {
			var others []string
			for _, c := range v.Candidates[1:] {
				others = append(others, fmt.Sprintf("%s (%d%%)", c.Number, c.Confidence))
			}
			p.detail("Other candidates: %s", strings.Join(others, ", "))
		}
		p.evidence("Found by", "", v.Evidence)
	}
}

// kenticoPages lists Kentico's own pages, also those that were not found.
func (p *printer) kenticoPages(k *scan.Kentico, mode string) {
	if len(k.Pages) == 0 && mode != "passive" {
		return
	}
	p.heading("Kentico pages checked")
	if len(k.Pages) == 0 {
		p.info("%s", noPagesText)
	}
	for _, pg := range k.Pages {
		p.info("%s: %s", pg.Name, pageText(pg))
		p.detail("%s", pg.URL)
	}
}

func (p *printer) theme(r *scan.Result) {
	p.heading("Main theme")
	t := r.MainTheme
	if t == nil {
		if r.DetectionMode == "aggressive" {
			p.info("Not detected: the main theme is found passively, and aggressive mode skips passive checks")
		} else {
			p.info("Not detected")
		}
		return
	}
	p.componentLine(t.Slug, t.Confidence, t.Vulnerabilities)
	p.themeDetails(t, "")
	if t.Parent != nil {
		p.detail("Parent theme: %s", t.Parent.Slug)
		p.themeDetails(t.Parent, "  ")
	}
}

func (p *printer) themes(ts []*scan.Theme) {
	p.heading(fmt.Sprintf("Other themes (%d)", len(ts)))
	if len(ts) == 0 {
		p.info("None found")
		return
	}
	for i, t := range ts {
		if i > 0 {
			p.printf("\n")
		}
		p.componentLine(t.Slug, t.Confidence, t.Vulnerabilities)
		p.themeDetails(t, "")
	}
}

func (p *printer) plugins(ps []*scan.Plugin) {
	p.heading(fmt.Sprintf("Plugins (%d)", len(ps)))
	if len(ps) == 0 {
		p.info("None found")
		return
	}
	for i, pl := range ps {
		if i > 0 {
			p.printf("\n")
		}
		p.componentLine(pl.Slug, pl.Confidence, pl.Vulnerabilities)
		if found := foundBy(pl.Evidence); found != "" && !p.o.Verbose {
			p.detail("Found by: %s", found)
		}
		if pl.Name != "" {
			p.detail("Name: %s", pl.Name)
		}
		p.detail("Version: %s", versionText(pl.Version))
		if src := versionSource(pl.Version); src != "" && !p.o.Verbose {
			p.detail("Version from: %s", src)
		}
		p.itemNotes(pl.LastUpdated, pl.Warnings, "")
		for _, b := range pl.Bundled {
			p.detail("%s", bundledText(b))
		}
		if p.o.Verbose {
			p.detail("Folder: %s (a plugin's folder is usually not browsable: 404 or 403 there is normal)", pl.Location)
			if pl.ReadmeURL != "" {
				p.detail("Readme: %s", pl.ReadmeURL)
			}
			p.evidence("Found by", "", pl.Evidence)
			if pl.Version != nil {
				p.evidence("Version found by", "", pl.Version.Evidence)
			}
		}
		p.vulns(pl.Vulnerabilities, pl.Possible, pl.Version, "")
		p.namedExploits(pl.Exploits, "plugin", pl.Version, "")
	}
}

// namedExploits lists the Exploit-DB entries that name a plugin or theme
// but no CVE: they were matched by name and version, so they may not apply.
func (p *printer) namedExploits(es []scan.Exploit, what string, v *scan.Version, indent string) {
	if len(es) == 0 {
		return
	}
	check := "check that they apply"
	if v != nil && v.Number != "" {
		check += " to " + v.Number
	}
	entries := fmt.Sprintf("%d Exploit-DB entries", len(es))
	if len(es) == 1 {
		entries = "1 Exploit-DB entry"
	}
	p.detail("%s%s %s (%s)", indent, p.style(bold, "Exploits that name this "+what+" but no CVE:"), entries, check)
	n := len(es)
	if !p.o.Verbose && n > 3 {
		n = 3
	}
	for _, e := range es[:n] {
		p.detail("%s  %s", indent, exploitLine(e))
	}
	if n < len(es) {
		p.detail("%s  %d more: -v lists them", indent, len(es)-n)
	}
}

func (p *printer) jsLibraries(libs []*scan.JSLibrary) {
	p.heading(fmt.Sprintf("JavaScript libraries (%d)", len(libs)))
	if len(libs) == 0 {
		p.info("None found")
		return
	}
	for i, l := range libs {
		if i > 0 {
			p.printf("\n")
		}
		name := l.Name
		if l.Version != nil && l.Version.Number != "" {
			name += " " + l.Version.Number
		}
		switch {
		case hasStrongVulns(l.Vulnerabilities):
			p.bad("%s", p.style(bold, name))
		default:
			p.good("%s", p.style(bold, name))
		}
		if l.Version == nil || l.Version.Number == "" {
			p.detail("Version: unknown")
		} else if l.Version.Confidence < 100 {
			p.detail("Version confidence: %d%%", l.Version.Confidence)
		}
		if l.Bundled {
			p.detail("The copy WordPress ships in wp-includes: it is updated with WordPress, not on its own")
		}
		urls := l.URLs
		if !p.o.Verbose && len(urls) > 1 {
			urls = urls[:1]
		}
		for _, u := range urls {
			p.detail("%s", u)
		}
		if p.o.Verbose && l.Version != nil {
			p.evidence("Version found by", "", l.Version.Evidence)
		}
		p.vulns(l.Vulnerabilities, nil, nil, "")
	}
}

func (p *printer) users(us []*scan.User) {
	p.heading(fmt.Sprintf("Users (%d)", len(us)))
	for i, u := range us {
		if i > 0 {
			p.printf("\n")
		}
		label := u.Username
		if label == "" {
			label = fmt.Sprintf("%q (display name only; not a username)", u.DisplayName)
		}
		if u.ID != 0 {
			label += fmt.Sprintf(" (ID %d)", u.ID)
		}
		p.good("%s", p.style(bold, label))
		if u.Username != "" && u.DisplayName != "" && u.DisplayName != u.Username {
			p.detail("Display name: %s", u.DisplayName)
		}
		if u.Confidence < 100 {
			p.detail("Confidence: %d%%", u.Confidence)
		}
		if p.o.Verbose {
			p.evidence("Found by", "", u.Evidence)
		}
	}
}

func (p *printer) timthumbs(ts []*scan.Timthumb) {
	p.heading(fmt.Sprintf("Timthumbs (%d)", len(ts)))
	for i, t := range ts {
		if i > 0 {
			p.printf("\n")
		}
		if hasStrongVulns(t.Vulnerabilities) {
			p.bad("%s", p.style(bold, t.URL))
		} else {
			p.good("%s", p.style(bold, t.URL))
		}
		p.detail("Version: %s", versionText(t.Version))
		p.vulns(t.Vulnerabilities, nil, nil, "")
	}
}

var mediaKinds = []struct{ kind, one, many string }{
	{"document", "document", "documents"},
	{"archive or data", "archive or data file", "archives or data files"},
	{"image", "image", "images"},
	{"audio or video", "audio or video file", "audio or video files"},
	{"unknown", "attachment page", "attachment pages"},
}

// maxMediaShown caps the media listed without -v.
const maxMediaShown = 25

// media lists uploaded files, documents and archives first: they are more
// likely than images to hold something that was not meant to be public.
func (p *printer) media(ms []*scan.Media) {
	kinds := map[string]int{}
	for _, m := range ms {
		kinds[scan.MediaKind(m)]++
	}
	var parts []string
	for _, k := range mediaKinds {
		if n := kinds[k.kind]; n == 1 {
			parts = append(parts, "1 "+k.one)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k.many))
		}
	}
	p.heading(fmt.Sprintf("Media (%d): %s", len(ms), strings.Join(parts, ", ")))
	sorted := slices.Clone(ms)
	rank := func(m *scan.Media) int {
		switch scan.MediaKind(m) {
		case "archive or data":
			return 0
		case "document":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(sorted, func(a, b *scan.Media) int {
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra - rb
		}
		return a.ID - b.ID
	})
	n := len(sorted)
	if !p.o.Verbose && n > maxMediaShown {
		n = maxMediaShown
	}
	for _, m := range sorted[:n] {
		where := m.URL
		if where == "" {
			where = m.PageURL + " (attachment page)"
		}
		line := fmt.Sprintf("ID %d: %s", m.ID, where)
		if m.MimeType != "" {
			line += " (" + m.MimeType + ")"
		}
		if rank(m) < 2 {
			p.info("%s", line)
		} else {
			p.good("%s", line)
		}
	}
	if n < len(sorted) {
		p.detail("%d more: -v or the JSON report lists them", len(sorted)-n)
	}
}

// componentLine prints the first line of a theme or plugin: a warning
// when a confirmed or likely vulnerability applies.
func (p *printer) componentLine(slug string, confidence int, vulns []scan.Vulnerability) {
	if hasStrongVulns(vulns) {
		p.bad("%s (confidence %d%%)", p.style(bold, slug), confidence)
	} else {
		p.good("%s (confidence %d%%)", p.style(bold, slug), confidence)
	}
}

func hasStrongVulns(vs []scan.Vulnerability) bool {
	for _, v := range vs {
		if v.Verdict != scan.VerdictPossible {
			return true
		}
	}
	return false
}

// versionText describes a component version and how it compares with the
// latest release.
func versionText(v *scan.Version) string {
	if v == nil || v.Number == "" {
		if v != nil && v.Latest != "" {
			return "unknown (the latest is " + v.Latest + ")"
		}
		return "unknown"
	}
	s := fmt.Sprintf("%s (confidence %d%%)", v.Number, v.Confidence)
	if l := latestText(v); l != "" {
		s += "; " + strings.ToLower(l[:1]) + l[1:]
	}
	return s
}

// bundledText explains a file a plugin copied from another product: what
// its banner says, and what that does and does not mean.
func bundledText(b scan.BundledFile) string {
	s := fmt.Sprintf("Bundles a file from %s %s", b.Name, b.Version)
	since := ""
	if b.Date != "" {
		s += " (built " + b.Date + ")"
		since = ", but this copy of the plugin was released on or after that date"
	}
	return s + ": " + b.URL + ". That is neither this plugin's version nor the version of " + b.Name + " on the site" + since
}

// weakVersion is the confidence below which a version comes from a single
// weak signal, such as the ?ver= of one file.
const weakVersion = 50

// foundBy says, in one line, the strongest sign that a plugin or theme is
// there, with a URL the reader can open to check it. A plugin's folder is
// not such a URL: most servers answer 404 or 403 for it.
func foundBy(ev []scan.Evidence) string {
	best := -1
	for i, e := range ev {
		if best < 0 || e.Confidence > ev[best].Confidence {
			best = i
		}
	}
	if best < 0 {
		return ""
	}
	e := ev[best]
	switch {
	case strings.HasPrefix(e.Method, "URLs in the ") && e.Value != "":
		// The page refers to a file in the plugin's folder.
		return e.Value + ", referenced by " + e.URL
	case e.URL == "":
		return e.Method
	case e.Value != "" && e.Value != e.URL && len(e.Value) <= 40:
		return e.Method + " (" + e.Value + "): " + e.URL
	}
	return e.Method + ": " + e.URL
}

// versionSource says where the reported version came from, so that it can
// be checked, and warns when that is a weak signal.
func versionSource(v *scan.Version) string {
	if v == nil || v.Number == "" {
		return ""
	}
	var best *scan.Evidence
	for i, e := range v.Evidence {
		if e.Value == v.Number && (best == nil || e.Confidence > best.Confidence) {
			best = &v.Evidence[i]
		}
	}
	if best == nil {
		return ""
	}
	s := best.Method
	if best.URL != "" {
		s += ": " + best.URL
	}
	if v.Confidence < weakVersion {
		why := "a single signal"
		if strings.HasPrefix(best.Method, "?ver=") {
			why = "plugins and themes do not always set ?ver= to their version"
		}
		s += " (weak: " + why + "; check it)"
	}
	return s
}

func latestText(v *scan.Version) string {
	switch {
	case v.Latest == "" || v.Number == "":
		return ""
	case v.Outdated:
		return "Outdated: the latest is " + v.Latest
	case v.Number == v.Latest:
		return "The latest release"
	}
	return ""
}

var verdictStyle = map[string]string{
	scan.VerdictConfirmed: bold,
	scan.VerdictLikely:    "",
	scan.VerdictPossible:  dim,
}

// vulns lists the vulnerabilities of a component. The possible ones are
// summed up in one line, unless the scan listed them (--possible).
func (p *printer) vulns(vs []scan.Vulnerability, possible *scan.PossibleVulns, v *scan.Version, indent string) {
	if len(vs) == 0 && possible == nil {
		return
	}
	var c scan.VulnCounts
	for _, v := range vs {
		switch v.Verdict {
		case scan.VerdictConfirmed:
			c.Confirmed++
		case scan.VerdictLikely:
			c.Likely++
		default:
			c.Possible++
		}
	}
	if len(vs) > 0 {
		p.detail("%s%s: %s", indent, p.style(bold, "Vulnerabilities"), countsText(c))
		for i, g := range vulnGroups(vs) {
			if g.Title != "" && i == 0 {
				p.detail("%s  %s", indent, groupsText)
			}
			if g.Title != "" {
				p.detail("%s  %s", indent, p.style(bold, g.Title))
			}
			for _, v := range g.Vulns {
				p.vuln(v, indent+"  ")
			}
		}
	}
	if possible != nil && !possible.Listed {
		p.detail("%s%s", indent, possibleText(possible, v))
	}
}

// possibleText sums up, in one line, the vulnerabilities that only may
// apply: the version is unknown, or only a secondary source puts it in the
// affected range.
func possibleText(ps *scan.PossibleVulns, v *scan.Version) string {
	s := fmt.Sprintf("Possible vulnerabilities: %d", ps.Count)
	if sev := severityCounts(ps); sev != "" {
		s += " (" + sev + ")"
	}
	if ps.NoAuth > 0 {
		need := "need"
		if ps.NoAuth == 1 {
			need = "needs"
		}
		s += fmt.Sprintf(", %d %s no account", ps.NoAuth, need)
	}
	if ps.Exploits > 0 {
		s += fmt.Sprintf(", %d with a public exploit", ps.Exploits)
	}
	them := "them"
	if ps.Count == 1 {
		them = "it"
	}
	if ps.FixedIn != "" {
		all := "all fixed"
		if ps.Count == 1 {
			all = "fixed"
		}
		s += fmt.Sprintf(", %s in %s", all, ps.FixedIn)
	}
	why := "the version is unknown"
	if v != nil && v.Number != "" {
		why = "only a secondary source says " + v.Number + " is affected"
	}
	return s + " (not listed: " + why + "; --possible lists " + them + ")"
}

func severityCounts(ps *scan.PossibleVulns) string {
	var parts []string
	if ps.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%d critical", ps.Critical))
	}
	if ps.High > 0 {
		parts = append(parts, fmt.Sprintf("%d high", ps.High))
	}
	return strings.Join(parts, ", ")
}

func (p *printer) vuln(v scan.Vulnerability, indent string) {
	sev := strings.ToUpper(v.Severity)
	if sev == "" {
		sev = "UNRATED"
	}
	title := v.Title
	if !p.o.Verbose {
		title = scan.ShortTitle(title)
	}
	p.detail("%s%s %s", indent, p.style(severityStyle[v.Severity], "["+sev+"]"), title)
	parts := []string{p.style(verdictStyle[v.Verdict], v.Verdict)}
	if len(v.CVE) > 0 {
		parts = append(parts, strings.Join(v.CVE, ", "))
	}
	if v.CVSS > 0 {
		parts = append(parts, fmt.Sprintf("CVSS %.1f", v.CVSS))
	}
	if a := affectsText(v); a != "" && !p.o.Verbose { // verbose has its own line
		parts = append(parts, a)
	}
	if f := fixedText(v); f != "" {
		parts = append(parts, f)
	}
	p.detail("%s  %s", indent, strings.Join(parts, " - "))
	if access := v.Access.Text(); access != "" {
		// What anyone can use stands out; what needs an account does not.
		style := ""
		if v.Access.Rank() <= 1 {
			style = bold
		}
		p.detail("%s  %s", indent, p.style(style, "Access: "+access))
	}
	if v.Note != "" {
		p.detail("%s  %s", indent, v.Note)
	}
	p.exploits(v.Exploits, indent+"  ")
	if p.o.Verbose {
		p.detail("%s  Affected: %s (%s)", indent, strings.Join(v.Affected, ", "), strings.Join(v.Sources, ", "))
		if v.CWE != "" {
			p.detail("%s  %s", indent, v.CWE)
		}
		for _, ref := range v.References {
			p.detail("%s  %s", indent, p.style(dim, ref))
		}
	} else if len(v.References) > 0 {
		p.detail("%s  %s", indent, p.style(dim, v.References[0]))
	}
}

// exploits prints a vulnerability's public exploits: how many each source
// has, then the links, most trustworthy first (three without -v). They are
// links only: cmsrecon never downloads or runs them.
func (p *printer) exploits(es []scan.Exploit, indent string) {
	if len(es) == 0 {
		return
	}
	p.detail("%s%s %s", indent, p.style(bold, "Public exploits:"), exploitCounts(es))
	n := len(es)
	if !p.o.Verbose && n > 3 {
		n = 3
	}
	for _, e := range es[:n] {
		p.detail("%s  %s", indent, exploitLine(e))
	}
	if n < len(es) {
		p.detail("%s  %d more: -v lists them", indent, len(es)-n)
	}
}

var exploitNames = map[string][2]string{
	vulndb.ExploitMetasploit:  {"Metasploit module", "Metasploit modules"},
	vulndb.ExploitDB:          {"Exploit-DB entry", "Exploit-DB entries"},
	vulndb.ExploitNuclei:      {"Nuclei template", "Nuclei templates"},
	vulndb.ExploitPacketStorm: {"Packet Storm file", "Packet Storm files"},
	vulndb.ExploitGitHub:      {"GitHub repository", "GitHub repositories"},
}

// exploitCounts sums exploits up by source: "1 Metasploit module, 2
// Exploit-DB entries (1 verified), 5 GitHub repositories (unreviewed)".
func exploitCounts(es []scan.Exploit) string {
	var parts []string
	for _, src := range vulndb.ExploitSources {
		n, verified := 0, 0
		for _, e := range es {
			if e.Source == src {
				n++
				if e.Verified {
					verified++
				}
			}
		}
		if n == 0 {
			continue
		}
		name := exploitNames[src][1]
		if n == 1 {
			name = exploitNames[src][0]
		}
		part := fmt.Sprintf("%d %s", n, name)
		switch {
		case verified > 0:
			part += fmt.Sprintf(" (%d verified)", verified)
		case src == vulndb.ExploitGitHub:
			part += " (unreviewed)"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

// exploitLine describes one exploit: its source, what to run or its
// title, and its link.
func exploitLine(e scan.Exploit) string {
	label := exploitNames[e.Source][0]
	if label == "" {
		label = e.Source
	}
	label = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(label, " module"), " entry"), " file")
	if e.Verified {
		label += ", verified"
	}
	what := e.Ref
	if what == "" && e.Source != vulndb.ExploitGitHub {
		what = e.Title
	}
	if len(what) > 90 {
		what = strings.ToValidUTF8(what[:87], "") + "..."
	}
	if what == "" {
		return label + ": " + e.URL
	}
	return label + ": " + what + " - " + e.URL
}

func countsText(c scan.VulnCounts) string {
	var parts []string
	for _, x := range []struct {
		n    int
		what string
	}{{c.Confirmed, "confirmed"}, {c.Likely, "likely"}, {c.Possible, "possible"}} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", x.n, x.what))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

var sourceNames = map[string]string{
	"wordfence": "Wordfence", "cve": "CVE List", "wporg": "WordPress.org", "retirejs": "retire.js", "exploits": "public exploits",
}

// withExploits counts the confirmed and likely vulnerabilities that have a
// public exploit.
func withExploits(r *scan.Result) int {
	n := 0
	count := func(vs []scan.Vulnerability) {
		for _, v := range vs {
			if v.Verdict != scan.VerdictPossible && len(v.Exploits) > 0 {
				n++
			}
		}
	}
	count(r.CoreVulnerabilities)
	if r.Kentico != nil {
		count(r.Kentico.Vulnerabilities)
	}
	for t := r.MainTheme; t != nil; t = t.Parent {
		count(t.Vulnerabilities)
	}
	for _, t := range r.Themes {
		count(t.Vulnerabilities)
	}
	for _, pl := range r.Plugins {
		count(pl.Vulnerabilities)
	}
	for _, l := range r.JSLibraries {
		count(l.Vulnerabilities)
	}
	for _, t := range r.Timthumbs {
		count(t.Vulnerabilities)
	}
	return n
}

// listedPossible reports whether the scan listed the possible
// vulnerabilities (--possible).
func listedPossible(r *scan.Result) bool {
	if r.Kentico != nil && r.Kentico.Possible != nil {
		return r.Kentico.Possible.Listed
	}
	if r.CorePossible != nil {
		return r.CorePossible.Listed
	}
	for _, pl := range r.Plugins {
		if pl.Possible != nil {
			return pl.Possible.Listed
		}
	}
	for t := r.MainTheme; t != nil; t = t.Parent {
		if t.Possible != nil {
			return t.Possible.Listed
		}
	}
	for _, t := range r.Themes {
		if t.Possible != nil {
			return t.Possible.Listed
		}
	}
	return false
}

// summary lists the most serious findings and vulnerabilities, most
// severe first, so that a long report ends with what matters.
func (p *printer) summary(r *scan.Result) {
	s := r.Summary
	if s == nil {
		return
	}
	p.heading("Summary")
	note := possibleNote(r)
	if note != "" {
		defer func() { p.bad("%s", note) }()
	}
	if len(s.Risks) == 0 {
		if s.VulnerabilitiesChecked && note != "" {
			p.info("No critical, high or medium finding, and no confirmed or likely vulnerability, but:")
		} else if s.VulnerabilitiesChecked {
			p.good("No critical, high or medium finding, and no confirmed or likely vulnerability")
		} else {
			p.info("No critical, high or medium finding; vulnerabilities were not checked (no vulnerability data)")
		}
		return
	}
	for _, rk := range s.Risks {
		line := rk.Line()
		if rk.URL != "" {
			line += " - " + rk.URL
		}
		switch rk.Severity {
		case scan.SeverityCritical, scan.SeverityHigh:
			p.bad("%s", p.style(severityStyle[rk.Severity], line))
		default:
			p.info("%s", line)
		}
	}
	if s.MoreRisks > 0 {
		p.detail("%d more in the full report", s.MoreRisks)
	}
}

// WriteBrief writes what was found and the summary in a few lines, for
// stderr when the report itself goes to a file.
func WriteBrief(w io.Writer, r *scan.Result, o Options) error {
	p := &printer{w: w, o: o}
	if r.Summary == nil {
		r.Summary = scan.Summarize(r)
	}
	var found []string
	if k := r.Kentico; k != nil {
		name := k.Product
		if n := k.Number(); n != "" {
			name = "Kentico " + n
		}
		found = append(found, name)
	}
	if r.Version != nil && r.Version.Number != "" {
		found = append(found, "WordPress "+r.Version.Number)
	}
	themes := len(r.Themes)
	for t := r.MainTheme; t != nil; t = t.Parent {
		themes++
	}
	for _, x := range []struct {
		n    int
		noun string
	}{{len(r.Plugins), "plugin"}, {themes, "theme"}, {len(r.JSLibraries), "JavaScript library"}, {len(r.Users), "user"},
		{len(r.InterestingFindings), "interesting finding"}} {
		if x.n > 0 {
			found = append(found, plural(x.n, x.noun))
		}
	}
	if len(found) > 0 {
		p.good("Found: %s", strings.Join(found, ", "))
	}
	c := r.VulnerabilityCounts
	switch {
	case r.Kentico != nil && !r.Summary.VulnerabilitiesChecked:
		p.bad("Vulnerabilities: %s", notCheckedText(r))
	case !r.Summary.VulnerabilitiesChecked:
		p.bad("Vulnerabilities not checked: there is no vulnerability data (run \"cmsrecon update\")")
	case c.Confirmed+c.Likely > 0:
		p.bad("Vulnerabilities: %s", countsText(c))
	default:
		p.good("Vulnerabilities: %s", countsText(c))
	}
	p.summary(r)
	return p.err
}

// notCheckedText says why no vulnerability was matched.
func notCheckedText(r *scan.Result) string {
	if r.Kentico != nil {
		return "Not checked: there is no Kentico vulnerability data. Run \"cmsrecon update\" (its cve source)"
	}
	return "Not checked: there is no vulnerability data. Run \"cmsrecon update\" (with a free Wordfence key for the best data)"
}

// cmsName is the CMS a report is about.
func cmsName(r *scan.Result) string {
	if r.Kentico != nil {
		return "Kentico"
	}
	return "WordPress"
}

func (p *printer) vulnSummary(r *scan.Result) {
	p.heading("Vulnerabilities")
	c := r.VulnerabilityCounts
	text := countsText(c)
	if c.Possible > 0 && !listedPossible(r) {
		text += " (the possible ones are counted, not listed: --possible lists them)"
	}
	switch {
	case c.Confirmed+c.Likely > 0:
		p.bad("%s", text)
	case c.Possible > 0:
		p.info("%s", text)
	case r.Summary != nil && !r.Summary.VulnerabilitiesChecked:
		p.bad("%s", notCheckedText(r))
	default:
		p.good("None matched")
	}
	if n := withExploits(r); n > 0 {
		what := fmt.Sprintf("%d of the confirmed and likely ones have", n)
		if n == 1 {
			what = "1 of the confirmed and likely ones has"
		}
		p.detail("%s", p.style(bold, what+" a public exploit or proof of concept (links above; review any code before running it)"))
	}
	if d := r.VulnerabilityData; d != nil && len(d.Sources) > 0 {
		var parts []string
		for _, s := range d.Sources {
			name := sourceNames[s.Name]
			if name == "" {
				name = s.Name
			}
			parts = append(parts, fmt.Sprintf("%s (%s)", name, s.UpdatedAt.Format("2006-01-02")))
		}
		p.detail("Data: %s", strings.Join(parts, ", "))
	} else {
		p.detail("No vulnerability data: run \"cmsrecon update\" to match vulnerabilities")
	}
}

// itemNotes prints when WordPress.org last saw an update of a plugin or
// theme, and what its folder exposes.
func (p *printer) itemNotes(updated string, warnings []string, indent string) {
	if updated != "" {
		p.detail("%sLast updated: %s (on WordPress.org)", indent, updated)
	}
	for _, w := range warnings {
		p.detail("%s%s %s", indent, p.style(yellow, "[!]"), w)
	}
}

func (p *printer) themeDetails(t *scan.Theme, indent string) {
	switch {
	case t.StyleURL != "":
		p.detail("%sStyle: %s", indent, t.StyleURL)
	case !p.o.Verbose:
		if found := foundBy(t.Evidence); found != "" {
			p.detail("%sFound by: %s", indent, found)
		}
	}
	if t.Name != "" {
		p.detail("%sName: %s", indent, t.Name)
	}
	if t.Author != "" {
		author := t.Author
		if t.AuthorURI != "" {
			author += " (" + t.AuthorURI + ")"
		}
		p.detail("%sAuthor: %s", indent, author)
	}
	p.detail("%sVersion: %s", indent, versionText(t.Version))
	if src := versionSource(t.Version); src != "" && !p.o.Verbose {
		p.detail("%sVersion from: %s", indent, src)
	}
	p.itemNotes(t.LastUpdated, t.Warnings, indent)
	if p.o.Verbose {
		p.detail("%sFolder: %s", indent, t.Location)
		p.evidence("Found by", indent, t.Evidence)
		if t.Version != nil {
			p.evidence("Version found by", indent, t.Version.Evidence)
		}
	}
	p.vulns(t.Vulnerabilities, t.Possible, t.Version, indent)
	p.namedExploits(t.Exploits, "theme", t.Version, indent)
}

func (p *printer) errors(errs []scan.RequestError, failed int) {
	n := max(len(errs), failed)
	if n == 0 {
		return
	}
	p.printf("\n")
	if !p.o.Verbose {
		p.bad("%s failed; the checks that needed them reported nothing (use -v to list them)", plural(n, "request"))
		return
	}
	p.bad("%s failed; the checks that needed them reported nothing:", plural(n, "request"))
	for _, e := range errs {
		p.detail("%s: %s", e.URL, e.Error)
	}
	if n > len(errs) {
		p.detail("%d more not listed", n-len(errs))
	}
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func formatSeconds(s float64) string {
	d := time.Duration(s * float64(time.Second))
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if base, ok := strings.CutSuffix(noun, "y"); ok && !strings.HasSuffix(base, "e") {
		return fmt.Sprintf("%d %sies", n, base) // library, entry
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
