package vulndb

import (
	"regexp"
	"strings"
)

// Authentication levels of Access.
const (
	AuthNone = "none" // no account
	AuthLow  = "low"  // an ordinary account: subscriber, contributor, author
	AuthHigh = "high" // an account that already manages the site or its content: editor, administrator
)

// Access is what an attacker needs before a vulnerability can be used. It
// is read from what the sources already say: the role in the advisory's
// title ("Authenticated (Contributor+)") and the CVSS vector's privileges
// and user interaction.
type Access struct {
	// Authentication is none, low or high; empty when no source says.
	Authentication string `json:"authentication,omitempty"`
	// Role is the lowest WordPress role the advisory names, in lower
	// case: subscriber, contributor, author, editor, administrator, or a
	// plugin's own (shop manager, customer). Empty when it names none.
	Role string `json:"role,omitempty"`
	// UserInteraction is true when a victim has to do something, such as
	// open a link while logged in (CSRF, reflected XSS).
	UserInteraction bool `json:"user_interaction,omitempty"`
	// OpenRegistration is set by a scan: the site lets anyone register,
	// which gives the account this vulnerability needs.
	OpenRegistration bool `json:"open_registration,omitempty"`
}

var (
	// "Authenticated (Contributor+)", "Authenticated(Shop manager+)".
	titleRoleRe = regexp.MustCompile(`(?i)\bauthenticated\s*\(\s*([a-z][a-z _/-]{1,30}?)\s*\+?\s*\)`)
	unauthRe    = regexp.MustCompile(`(?i)\bunauthenticated\b`)
	// A victim's action: CSRF and reflected XSS need one whatever the
	// vector says.
	victimRe = regexp.MustCompile(`(?i)cross[- ]site request forgery|\bCSRF\b|\breflected\b`)
)

// roleNames maps the spellings advisories use to one name per role.
var roleNames = map[string]string{
	"admin": "administrator", "administrator": "administrator", "super admin": "super administrator",
	"super administrator": "super administrator", "superadmin": "super administrator",
	"editor": "editor", "author": "author", "contributor": "contributor", "subscriber": "subscriber",
	"shop manager": "shop manager", "shop-manager": "shop manager", "customer": "customer",
}

// highRoles already manage the site or everyone's content: CVSS counts
// them as high privileges.
var highRoles = map[string]bool{"administrator": true, "super administrator": true, "editor": true, "shop manager": true}

// AccessOf reads what a vulnerability needs from its title and its CVSS
// vector. The title wins: Wordfence names the exact role there, while the
// vector only says low or high. It returns nil when neither says anything.
func AccessOf(title, vector string) *Access {
	a := &Access{}
	if m := titleRoleRe.FindStringSubmatch(title); m != nil {
		role := strings.ToLower(strings.Join(strings.Fields(m[1]), " "))
		if name, ok := roleNames[role]; ok {
			role = name
		}
		a.Role = role
		a.Authentication = AuthLow
		if highRoles[role] {
			a.Authentication = AuthHigh
		}
		if role == "custom" { // "Authenticated (Custom+)": a role the plugin defines
			a.Role = ""
		}
	} else if unauthRe.MatchString(title) {
		a.Authentication = AuthNone
	}
	pr, ui := vectorAccess(vector)
	if a.Authentication == "" {
		a.Authentication = pr
	}
	a.UserInteraction = ui || victimRe.MatchString(title)
	if a.Authentication == "" && !a.UserInteraction {
		return nil
	}
	return a
}

// vectorAccess reads the privileges required and the user interaction
// from a CVSS vector of any version: PR and UI in 3.x and 4.0, Au in 2.0.
func vectorAccess(vector string) (auth string, interaction bool) {
	for _, part := range strings.Split(vector, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		switch k {
		case "PR":
			auth = map[string]string{"N": AuthNone, "L": AuthLow, "H": AuthHigh}[v]
		case "Au": // CVSS 2.0: none, single or multiple authentications
			auth = map[string]string{"N": AuthNone, "S": AuthLow, "M": AuthLow}[v]
		case "UI":
			interaction = v == "R" || v == "P" || v == "A"
		}
	}
	return auth, interaction
}

// Text says in a few words what the attack needs, for people: "no account
// needed", "needs a Contributor account or higher". Empty for nil.
func (a *Access) Text() string {
	if a == nil {
		return ""
	}
	var s string
	switch {
	case a.Role != "" && a.Authentication == AuthHigh && a.Role != "editor" && a.Role != "shop manager":
		s = "needs " + article(a.Role) + " " + titleCase(a.Role) + " account"
	case a.Role != "":
		s = "needs " + article(a.Role) + " " + titleCase(a.Role) + " account or higher"
	case a.Authentication == AuthNone:
		s = "no account needed"
	case a.Authentication == AuthLow:
		s = "needs an account (any low-privilege one)"
	case a.Authentication == AuthHigh:
		s = "needs a high-privilege account (such as an administrator)"
	}
	if a.OpenRegistration {
		s += ", which anyone can get: registration is open on this site"
	}
	if a.UserInteraction {
		victim := "a logged-in user"
		if a.Authentication == AuthNone || a.Authentication == "" {
			victim = "a user of the site"
		}
		if s != "" {
			s += "; "
		}
		s += victim + " must be tricked into opening a link or page"
	}
	return s
}

// Short is Text in a couple of words, for a one-line summary: "no
// account", "Contributor+", "admin".
func (a *Access) Short() string {
	if a == nil {
		return ""
	}
	var s string
	switch {
	case a.Role != "" && a.Authentication == AuthHigh && a.Role != "editor" && a.Role != "shop manager":
		s = "needs " + titleCase(a.Role)
	case a.Role != "":
		s = "needs " + titleCase(a.Role) + "+"
	case a.Authentication == AuthNone:
		s = "no account needed"
	case a.Authentication == AuthLow:
		s = "needs an account"
	case a.Authentication == AuthHigh:
		s = "needs a high-privilege account"
	}
	if a.UserInteraction {
		if s != "" {
			s += ", "
		}
		s += "a victim's click"
	}
	return s
}

// Rank orders vulnerabilities by how easy they are to reach: no account
// and no victim first.
func (a *Access) Rank() int {
	if a == nil {
		return 3
	}
	r := map[string]int{AuthNone: 0, AuthLow: 2, AuthHigh: 4, "": 3}[a.Authentication]
	if a.Authentication == AuthLow && a.OpenRegistration {
		r = 1 // anyone can get the account
	}
	if a.UserInteraction {
		r++
	}
	return r
}

func article(word string) string {
	if strings.ContainsRune("aeiou", rune(word[0])) {
		return "an"
	}
	return "a"
}

func titleCase(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}
