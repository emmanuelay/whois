package serverlist

import (
	"reflect"
	"testing"
	"time"
)

func TestFormatAndParse(t *testing.T) {
	want := List{
		Generated: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC),
		Entries: []Entry{
			{TLD: "com", WHOIS: "whois.example.com", RDAP: []string{"https://a.example/", "http://b.example/x/"}},
			{TLD: "dev", RDAP: []string{"https://a.example/"}},
			{TLD: "gr"},
			{TLD: "xn--p1ai", WHOIS: "whois.example.ru"},
		},
	}
	shuffled := List{want.Generated, []Entry{want.Entries[2], want.Entries[0], want.Entries[3], want.Entries[1]}}
	got, err := Parse(string(shuffled.Format()))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseRejects(t *testing.T) {
	const date = "# Generated: 2026-12-28\n"
	for name, data := range map[string]string{
		"no date":       "com - -\n",
		"bad date":      "# Generated: today\n",
		"missing field": date + "com -\n",
		"unsorted":      date + "org - -\ncom - -\n",
		"duplicate":     date + "com - -\ncom - -\n",
		"upper case":    date + "COM - -\n",
		"host and port": date + "com whois.example.com:43 -\n",
		"bare host":     date + "com localhost -\n",
		"not a url":     date + "com - rdap.example.com\n",
		"other scheme":  date + "com - ftp://rdap.example.com/\n",
		"dash and url":  date + "com - - https://rdap.example.com/\n",
		"blank line":    date + "\ncom - -\n",
	} {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
