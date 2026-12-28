package whois

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CreatedAt returns CreatedDate as a time in UTC. See ExpiresAt for the rules.
func (d *Domain) CreatedAt() (time.Time, bool) {
	if d == nil {
		return time.Time{}, false
	}
	return parseDate(d.CreatedDate, d.Extension)
}

// UpdatedAt returns UpdatedDate as a time in UTC. See ExpiresAt for the rules.
func (d *Domain) UpdatedAt() (time.Time, bool) {
	if d == nil {
		return time.Time{}, false
	}
	return parseDate(d.UpdatedDate, d.Extension)
}

// ExpiresAt returns ExpirationDate as a time in UTC. It reports false if the
// date is missing or cannot be read reliably, such as "before Aug-1996", or
// "03/04/2020" from a registry whose day and month order is unknown.
//
// Many registries leave out the time zone, or the time altogether. Those dates
// are read as UTC, and as midnight, so they can be off by some hours.
//
// It is safe to call on a nil Domain.
func (d *Domain) ExpiresAt() (time.Time, bool) {
	if d == nil {
		return time.Time{}, false
	}
	return parseDate(d.ExpirationDate, d.Extension)
}

// dayFirstTLDs and monthFirstTLDs list the registries known to write numeric
// dates with slashes or hyphens and the year last. Dots always mean day first.
var (
	dayFirstTLDs = tldSet("bg es fr hk hm il im lu nl pm pt re sm tf tn ug wf yt")
	// Both registries were run by Freenom.
	monthFirstTLDs = tldSet("cf tk")
)

func tldSet(list string) map[string]bool {
	set := map[string]bool{}
	for _, tld := range strings.Fields(list) {
		set[tld] = true
	}
	return set
}

// zoneOffsets holds the zone abbreviations registries use, in hours east of
// UTC. Go only resolves abbreviations of the local zone.
var zoneOffsets = map[string]int{
	"UTC": 0, "GMT": 0, "Z": 0,
	"CET": 1, "CEST": 2, "EET": 2, "EEST": 3, "EAT": 3, "MSK": 3,
	"JST": 9, "KST": 9, "CLT": -4, "CLST": -3,
}

var (
	// "2026-06-06", "2028. 07. 14.", "2001-Aug-23"
	yearFirstDate = regexp.MustCompile(`^(\d{4})[-/.] ?(\d{1,2}|[A-Za-z]{3,9})[-/.] ?(\d{1,2})\.?`)
	// "20190523"
	compactDate = regexp.MustCompile(`^(\d{4})(\d\d)(\d\d)`)
	// "02-Jul-2027", "16 Jan 2027", "2nd April, 2001", "Friday 7th Nov 2003"
	dayMonthNameDate = regexp.MustCompile(`^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,? )?(\d{1,2})(?:st|nd|rd|th)?[-/. ]([A-Za-z]{3,9})[-/., ]{1,2}(\d{4})\b`)
	// "June 15 2026", "Tue Feb 19 2013", "Jan 2, 2006"
	monthNameDayDate = regexp.MustCompile(`^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,? )?([A-Za-z]{3,9}) (\d{1,2})(?:st|nd|rd|th)?,? (\d{4})\b`)
	// "Tue Feb 10 09:42:42 2004", "Tue Apr 23 14:05:00 GMT 2002"
	clockBeforeYear = regexp.MustCompile(`^((?:[A-Z][a-z]{2} )?[A-Z][a-z]{2} \d{1,2}) (\d{1,2}:\d\d:\d\d(?: [A-Z]{1,5})?) (\d{4})$`)
	// "31.8.2026", "03-04-2020", "12/18/2001"
	yearLastDate = regexp.MustCompile(`^(\d{1,2})([-/.]) ?(\d{1,2})[-/.] ?(\d{4})\b`)

	clockTime  = regexp.MustCompile(`^(?:-?T|,? (?:at )?)(\d{1,2}):(\d\d)(?::(\d\d)(?:\.(\d{1,9})\d*)?)?(?: ?([AaPp])[Mm]\b)?`)
	zoneOffset = regexp.MustCompile(`^ ?\(?(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d\d))?\b`)
	zoneName   = regexp.MustCompile(`^ ?\(?([A-Z]{1,5})\b`)
)

// parseDate reads a date as registries write it. The TLD settles the order of
// day and month where the date itself does not.
func parseDate(s, tld string) (time.Time, bool) {
	s = strings.Join(strings.Fields(s), " ")
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	if m := clockBeforeYear.FindStringSubmatch(s); m != nil {
		s = m[1] + " " + m[3] + " " + m[2]
	}

	var year, month, day, matched string
	if m := yearFirstDate.FindStringSubmatch(s); m != nil {
		matched, year, month, day = m[0], m[1], m[2], m[3]
	} else if m := compactDate.FindStringSubmatch(s); m != nil {
		matched, year, month, day = m[0], m[1], m[2], m[3]
	} else if m := dayMonthNameDate.FindStringSubmatch(s); m != nil {
		matched, day, month, year = m[0], m[1], m[2], m[3]
	} else if m := monthNameDayDate.FindStringSubmatch(s); m != nil {
		matched, month, day, year = m[0], m[1], m[2], m[3]
	} else if m := yearLastDate.FindStringSubmatch(s); m != nil {
		matched, day, month, year = m[0], m[1], m[3], m[4]
		if m[2] != "." {
			first, second := atoi(m[1]), atoi(m[3])
			tld = strings.ToLower(tld)
			switch {
			case first == second, first > 12:
			case second > 12, monthFirstTLDs[tld]:
				day, month = month, day
			case dayFirstTLDs[tld]:
			default:
				return time.Time{}, false
			}
		}
	} else {
		return time.Time{}, false
	}

	rest := s[len(matched):]
	if rest != "" && rest[0] >= '0' && rest[0] <= '9' {
		return time.Time{}, false // a longer number, not a date
	}

	mon, ok := parseMonth(month)
	if !ok {
		return time.Time{}, false
	}
	date := time.Date(atoi(year), mon, atoi(day), 0, 0, 0, 0, time.UTC)
	if date.Day() != atoi(day) || date.Month() != mon {
		return time.Time{}, false // time.Date turns February 30 into March 2
	}

	m := clockTime.FindStringSubmatch(rest)
	if m == nil {
		return date, true
	}
	hour, minute, second := atoi(m[1]), atoi(m[2]), atoi(m[3])
	if m[5] != "" {
		if hour < 1 || hour > 12 {
			return time.Time{}, false
		}
		hour %= 12
		if strings.EqualFold(m[5], "p") {
			hour += 12
		}
	}
	if hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	nanos := atoi((m[4] + "000000000")[:9])
	t := date.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute +
		time.Duration(second)*time.Second + time.Duration(nanos))

	return t.Add(-parseZone(rest[len(m[0]):])), true
}

// parseMonth reads a month number, or an English month name of which at least
// three letters are given.
func parseMonth(s string) (time.Month, bool) {
	if n, err := strconv.Atoi(s); err == nil {
		return time.Month(n), n >= 1 && n <= 12
	}
	for m := time.January; m <= time.December; m++ {
		if name := m.String(); len(s) >= 3 && len(s) <= len(name) && strings.EqualFold(name[:len(s)], s) {
			return m, true
		}
	}
	return 0, false
}

// parseZone returns the offset east of UTC, or zero if none is recognised.
func parseZone(s string) time.Duration {
	if m := zoneOffset.FindStringSubmatch(s); m != nil {
		offset := time.Duration(atoi(m[2]))*time.Hour + time.Duration(atoi(m[3]))*time.Minute
		if m[1] == "-" {
			return -offset
		}
		return offset
	}
	if m := zoneName.FindStringSubmatch(s); m != nil {
		return time.Duration(zoneOffsets[m[1]]) * time.Hour
	}
	return 0
}

// atoi converts digits already matched by a pattern; empty means zero.
func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
