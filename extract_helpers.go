package whois

// Small extraction helpers shared across extract_domain.go,
// extract_registrar.go, and extract_contact.go.

import (
	"strings"
	"time"
)

// isASCII reports whether s contains only 7-bit ASCII characters. Used to
// distinguish .ua's bare-Latin contact fields from their `-loc` Cyrillic
// transliterations.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func isEmptyContact(c *Contact) bool {
	if c == nil {
		return true
	}
	return c.ID == "" && c.Name == "" && c.Organization == "" &&
		c.Street == "" && c.City == "" && c.Province == "" &&
		c.PostalCode == "" && c.Country == "" && c.Phone == "" &&
		c.PhoneExt == "" && c.Fax == "" && c.FaxExt == "" &&
		c.Email == "" && c.ReferralURL == ""
}

// extractStatusCode extracts the status code from a value that may contain URLs
// or trailing free-text descriptions. The strips run sequentially (URL first,
// then description, then trailing punctuation) so a value like
// "clientDeleteProhibited - status prevent deletion (статус ...)" or
// "clientTransferProhibited -- https://icann.org/epp#..."
// is reduced all the way to "clientDeleteProhibited" / "clientTransferProhibited".
func extractStatusCode(value string) string {
	// Strip a trailing URL first (with any leading separator) — both
	// "status (https://...)" and "status -- https://..." land here.
	if idx := strings.Index(value, " https://"); idx > 0 {
		value = value[:idx]
	}
	if idx := strings.Index(value, " http://"); idx > 0 {
		value = value[:idx]
	}
	// Strip a trailing parenthetical "(https://...)" or any other paren note.
	if idx := strings.Index(value, " ("); idx > 0 {
		value = value[:idx]
	}
	// Strip a trailing " - <free-text description>" suffix (.kz emits this).
	if idx := strings.Index(value, " - "); idx > 0 {
		value = value[:idx]
	}
	value = strings.TrimSpace(value)
	// Strip dangling separator characters left over from the URL/description
	// removal: " --" (.com double-dash separator), " -" (.kz trailing dash),
	// trailing commas, semicolons, colons.
	for {
		switch {
		case strings.HasSuffix(value, " --"):
			value = strings.TrimSpace(value[:len(value)-3])
		case strings.HasSuffix(value, " -"):
			value = strings.TrimSpace(value[:len(value)-2])
		case strings.HasSuffix(value, ",") || strings.HasSuffix(value, ";") || strings.HasSuffix(value, ":"):
			value = strings.TrimSpace(value[:len(value)-1])
		default:
			goto done
		}
	}
done:
	// .nz: "200 Active" — when the first whitespace-separated token is a numeric
	// HTTP-style code, take only that token.
	v := strings.TrimSpace(value)
	if idx := strings.IndexAny(v, " \t"); idx > 0 {
		first := v[:idx]
		allDigits := first != ""
		for _, r := range first {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return first
		}
	}
	// .su: "NOT DELEGATED" should render as "not delegated" — lowercase multi-word
	// status phrases (single tokens like "REGISTERED" or "Active" keep their case).
	if strings.Contains(v, " ") {
		v = strings.ToLower(v)
	}
	return v
}

// parseDate attempts to parse a date string into time.Time
func parseDate(dateStr string) *time.Time {
	dateStr = strings.TrimSpace(dateStr)
	if dateStr == "" {
		return nil
	}

	// List of common date formats in WHOIS data
	formats := []string{
		time.RFC3339,
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"02-Jan-2006",
		"2006.01.02",
		"2006/01/02",
		"20060102",
		"20060102 15:04:05",
		"02.01.2006",
		"02/01/2006",
		"02-01-2006",           // .hk format
		"01/02/2006",           // .tk format (US MM/DD/YYYY)
		"02.01.2006 15:04:05", // .fi format with time
		"2.1.2006 15:04:05",    // .fi format with time (short day)
		"2.1.2006",             // .fi format (short)
		"15.1.2006 15:04:05",   // .fi format (2-digit day, 1-digit month)
		"15.12.2006 15:04:05",  // .fi format (2-digit day and month)
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05.999999999-0700",
		// Add more formats as needed
	}

	for _, format := range formats {
		if t, err := time.Parse(format, dateStr); err == nil {
			return &t
		}
	}

	return nil
}

// deduplicate removes duplicate strings from a slice while preserving order
func deduplicate(slice []string) []string {
	seen := make(map[string]bool)
	result := []string{}
	for _, item := range slice {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// isIPAddress checks if a string looks like an IP address (v4 or v6)
// looksLikeHostname returns true if s could plausibly be a DNS name. Used to filter
// junk values that leak into nameserver lists when continuation logic over-greedily
// captures trailing legal text.
func looksLikeHostname(s string) bool {
	if s == "" {
		return false
	}
	// Must contain a dot (e.g. "ns1.example.com")
	if !strings.Contains(s, ".") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') &&
			r != '.' && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func isIPAddress(s string) bool {
	dots := strings.Count(s, ".")
	colons := strings.Count(s, ":")

	// IPv4: has 3 dots and all parts are numeric
	if dots == 3 && colons == 0 {
		parts := strings.Split(s, ".")
		if len(parts) == 4 {
			allNumeric := true
			for _, part := range parts {
				if part == "" {
					allNumeric = false
					break
				}
				for _, ch := range part {
					if ch < '0' || ch > '9' {
						allNumeric = false
						break
					}
				}
				if !allNumeric {
					break
				}
			}
			return allNumeric
		}
	}

	// IPv6: has multiple colons and only contains hex digits, colons
	if colons >= 2 {
		for _, ch := range s {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
			     (ch >= 'A' && ch <= 'F') || ch == ':') {
				return false
			}
		}
		return true
	}

	return false
}
