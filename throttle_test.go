package whois

import "testing"

func TestIsThrottled(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"empty", "", false},
		{"normal record", "Domain Name: example.com\nRegistrar: Example", false},
		{"verisign rate limit", "WHOIS LIMIT EXCEEDED - SEE WWW.VERISIGN.COM", true},
		{"queries per second", "You exceeded the maximum number of queries per second.", true},
		{"nominet too many", "Too many requests from your IP address.", true},
		{"please try again later", "Service unavailable, please try again later.", true},
		{"afnic blocked", "Your access has been temporarily blocked.", true},
		{"throttle word", "Request throttled, slow down.", true},
		{"case insensitive", "RATE LIMIT REACHED", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsThrottled(c.body); got != c.want {
				t.Errorf("IsThrottled(%q) = %v, want %v", c.body, got, c.want)
			}
		})
	}
}
