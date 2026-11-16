package vulndb

import "testing"

func TestAccessOf(t *testing.T) {
	for _, tc := range []struct {
		title, vector string
		auth, role    string
		interaction   bool
		text, short   string
		rank          int
	}{
		{"TheGem Theme Elements <= 5.11.1 - Authenticated (Contributor+) Local File Inclusion", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			AuthLow, "contributor", false, "needs a Contributor account or higher", "needs Contributor+", 2},
		{"Contact Form 7 <= 5.3.1 - Unrestricted File Upload", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			AuthNone, "", false, "no account needed", "no account needed", 0},
		{"Plugin <= 1.0 - Unauthenticated Stored Cross-Site Scripting", "",
			AuthNone, "", false, "no account needed", "no account needed", 0},
		{"Plugin <= 1.0 - Authenticated (Subscriber+) Arbitrary Options Update", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			AuthLow, "subscriber", false, "needs a Subscriber account or higher", "needs Subscriber+", 2},
		{"Plugin <= 1.0 - Authenticated (Administrator+) SQL Injection", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
			AuthHigh, "administrator", false, "needs an Administrator account", "needs Administrator", 4},
		{"Plugin <= 1.0 - Authenticated(Admin+) Stored XSS", "", AuthHigh, "administrator", false, "needs an Administrator account", "needs Administrator", 4},
		{"Plugin <= 1.0 - Authenticated (Editor+) Stored XSS", "", AuthHigh, "editor", false, "needs an Editor account or higher", "needs Editor+", 4},
		{"Shop <= 1.0 - Authenticated (Shop manager+) SQL Injection", "", AuthHigh, "shop manager", false, "needs a Shop Manager account or higher", "needs Shop Manager+", 4},
		{"Plugin <= 1.0 - Authenticated (Custom+) Privilege Escalation", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			AuthLow, "", false, "needs an account (any low-privilege one)", "needs an account", 2},
		{"Plugin <= 1.0 - Cross-Site Request Forgery to Settings Update", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
			AuthNone, "", true, "no account needed; a user of the site must be tricked into opening a link or page", "no account needed, a victim's click", 1},
		{"Plugin <= 1.0 - Reflected Cross-Site Scripting", "", "", "", true, "a user of the site must be tricked into opening a link or page", "a victim's click", 4},
		// A Patchstack title names no role: the vector says what is needed.
		{"WordPress Elementor Website Builder plugin <= 4.3.5 - Cross Site Scripting (XSS) vulnerability", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:L",
			AuthLow, "", true, "needs an account (any low-privilege one); a logged-in user must be tricked into opening a link or page", "needs an account, a victim's click", 3},
		{"Old <= 1.0 - SQL Injection", "AV:N/AC:L/Au:S/C:P/I:P/A:P", AuthLow, "", false, "needs an account (any low-privilege one)", "needs an account", 2},
		{"New <= 1.0 - Injection", "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", AuthHigh, "", true,
			"needs a high-privilege account (such as an administrator); a logged-in user must be tricked into opening a link or page", "needs a high-privilege account, a victim's click", 5},
	} {
		a := AccessOf(tc.title, tc.vector)
		if a == nil {
			t.Errorf("%s: no access", tc.title)
			continue
		}
		if a.Authentication != tc.auth || a.Role != tc.role || a.UserInteraction != tc.interaction {
			t.Errorf("%s: access = %+v, want %s / %q / %v", tc.title, *a, tc.auth, tc.role, tc.interaction)
		}
		if a.Text() != tc.text || a.Short() != tc.short || a.Rank() != tc.rank {
			t.Errorf("%s:\n text  %q (want %q)\n short %q (want %q)\n rank  %d (want %d)", tc.title, a.Text(), tc.text, a.Short(), tc.short, a.Rank(), tc.rank)
		}
	}

	// Neither the title nor a vector says anything.
	if a := AccessOf("jQuery < 3.5.0 - XSS in htmlPrefilter", ""); a != nil {
		t.Errorf("unknown access = %+v", a)
	}
	var none *Access
	if none.Text() != "" || none.Short() != "" || none.Rank() != 3 {
		t.Error("a nil access says nothing")
	}

	// Anyone can get a Subscriber account when registration is open.
	a := AccessOf("Plugin <= 1.0 - Authenticated (Subscriber+) Arbitrary File Upload", "")
	a.OpenRegistration = true
	if a.Rank() != 1 || a.Text() != "needs a Subscriber account or higher, which anyone can get: registration is open on this site" {
		t.Errorf("open registration: %q, rank %d", a.Text(), a.Rank())
	}
}
