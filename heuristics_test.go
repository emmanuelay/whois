package whois

import "testing"

func TestIsOrganizationName(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		// Should be detected as organization
		{"Google Inc.", true},
		{"Acme Ltd", true},
		{"ACTIVE 24, s.r.o.", false}, // no marker — short suffix only
		{"MarkMonitor International Limited", true},
		{"Foo LLC", true},
		{"Cloud Communication Technology Ltd.", true},
		{"Federal Office of Communications (OFCOM)", true},
		{"Some University", true},
		{"Apple Foundation", true},
		{"Tucows Domains Inc.", true},

		// Should NOT be detected
		{"", false},
		{"Individual", false},
		{"Private Person", false},
		{"John Smith", false},
		{"", false},
		{"include this", false}, // "include" must not match "inc"
	}
	for _, c := range cases {
		got := IsOrganizationName(c.in)
		if got != c.want {
			t.Errorf("IsOrganizationName(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestLooksLikeHandleID(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"MS57072JP", true},     // .jp handle
		{"mmr-170347", true},    // .sk handle
		{"A24C-154952", true},   // .sk handle
		{"AIG11984868-NICAT", true}, // .at handle
		{"Individual", false},        // .rs literal name (no digits)
		{"Google Inc", false},        // has spaces
		{"", false},
		{"a-very-long-handle-id-string-here-too-long", false},
		{"abc", false},               // no digits
	}
	for _, c := range cases {
		if got := LooksLikeHandleID(c.in); got != c.want {
			t.Errorf("LooksLikeHandleID(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestLooksLikeStaleHandleName(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"ACTI-0024", true},    // .sk handle in Name field
		{"MARK-0292", true},
		{"DOMENUS-SU", true},   // .su handle but DOMENUS-SU has only -, no digit. Need digit OR dash.
		// Actually this fixture is the legitimate registrar name, not a handle.
		// Whether it's "stale" depends on context — heuristic should accept any
		// uppercase + dash/digit.
		{"John Smith", false},        // has space
		{"Google", false},            // no dash/digit
		{"google-corp", false},       // not uppercase
		{"", false},
	}
	for _, c := range cases {
		if got := LooksLikeStaleHandleName(c.in); got != c.want {
			t.Errorf("LooksLikeStaleHandleName(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestRolePriority(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"registrant", 100},
		{"admin", 50},
		{"admin-c", 50},
		{"tech", 30},
		{"tech-c", 30},
		{"billing", 20},
		{"billing-c", 20},
		{"zone", 10},
		{"zone-c", 10},
		{"unknown", 0},
		{"", 0},
		{"REGISTRANT", 100}, // case-insensitive
	}
	for _, c := range cases {
		if got := RolePriority(c.in); got != c.want {
			t.Errorf("RolePriority(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}
