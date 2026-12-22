package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// UpdateSources are the data sources "cmsrecon update" knows, in the order
// they run.
var UpdateSources = []string{"wordfence", "cve", "wporg", "retirejs", "exploits", "corehashes"}

// UpdateOptions is a validated update configuration.
type UpdateOptions struct {
	DataDir      string
	Sources      []string
	WordfenceKey string
	Proxy        *url.URL
	Timeout      time.Duration
}

// ParseUpdate parses the arguments of the update command. The Wordfence
// key defaults to the WORDFENCE_API_KEY environment variable.
func ParseUpdate(args []string, out io.Writer) (*UpdateOptions, error) {
	o := &UpdateOptions{}
	var sources, proxy string
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&o.DataDir, "data-dir", "", "")
	fs.StringVar(&sources, "sources", strings.Join(UpdateSources, ","), "")
	fs.StringVar(&o.WordfenceKey, "wordfence-key", os.Getenv("WORDFENCE_API_KEY"), "")
	fs.StringVar(&proxy, "proxy", "", "")
	timeout := durationFlag{d: 60 * time.Second, bare: time.Second}
	fs.Var(&timeout, "timeout", "")
	var config string
	fs.StringVar(&config, "config", "", "")
	cfgArgs, _, err := configArgs(args, fs)
	if err != nil {
		return nil, err
	}
	args = append(cfgArgs, args...)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, UpdateUsage)
		}
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	for _, s := range strings.Split(sources, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if !slices.Contains(UpdateSources, s) {
			return nil, fmt.Errorf("unknown source %q in --sources (use %s)", s, strings.Join(UpdateSources, ", "))
		}
		if !slices.Contains(o.Sources, s) {
			o.Sources = append(o.Sources, s)
		}
	}
	if len(o.Sources) == 0 {
		return nil, errors.New("--sources is empty")
	}
	if proxy != "" {
		if o.Proxy, err = parseProxy(proxy); err != nil {
			return nil, err
		}
	}
	if o.Timeout = timeout.d; o.Timeout <= 0 {
		return nil, errors.New("--timeout must be positive")
	}
	o.WordfenceKey = strings.TrimSpace(o.WordfenceKey)
	if o.DataDir == "" {
		o.DataDir = defaultDataDir()
	}
	if o.DataDir == "" {
		return nil, errors.New("no cache directory found: use --data-dir")
	}
	return o, nil
}

// UpdateUsage is the help text of the update command.
const UpdateUsage = `Usage:
  cmsrecon update [options]

Downloads the vulnerability data and plugin lists that scans use. A scan
never contacts these sources; run update again to refresh them.

Sources (all by default):
  wordfence   Wordfence Intelligence feed: WordPress core, plugin and theme
              vulnerabilities. Needs a free API key from a Wordfence account
  cve         CVE List: a cross-check of the version ranges, the only
              vulnerability source without a Wordfence key, and the one for
              Kentico. Downloads the
              daily release (about 500 MB), skipped when it has not changed
  wporg       WordPress.org: popular plugins and themes with their latest
              versions, and every plugin and theme slug (for -e ap, at)
  retirejs    retire.js: vulnerable JavaScript libraries
  exploits    Public exploits and proofs of concept by CVE, from Exploit-DB,
              Metasploit, Nuclei templates and PoC-in-GitHub (about 30 MB).
              Scans link to them; cmsrecon never downloads or runs them
  corehashes  WordPress.org checksums of every WordPress release since 3.0,
              to tell the core version from file hashes. The first update
              asks for each release (several hundred small requests); later
              ones only for new releases

Options:
      --data-dir DIR          Where to store the data (default: <user cache dir>/cmsrecon)
      --sources LIST          Comma-separated sources to update (default: all of them)
      --wordfence-key KEY     Wordfence Intelligence API key (default: $WORDFENCE_API_KEY)
      --proxy URL             Proxy for the downloads (default: the HTTPS_PROXY environment variable)
      --timeout DURATION      How long to wait for a server to answer (default 60s)

Set GITHUB_TOKEN to raise GitHub's API rate limit for the CVE List.

The data directory holds about 10 to 25 MB; the update prints the size of
each source and the total. The CVE List needs about 1 GB of free space
while it is read. With a Wordfence key, leaving it out of --sources saves
most of the download.

Exit codes:
  0    Every requested source was updated or skipped
  1    A source failed; the others were still updated
  2    Invalid command line
  130  Interrupted with Ctrl-C
`
