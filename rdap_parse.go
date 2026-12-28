package whois

// rdap_parse.go: maps an RDAP domain object (RFC 9083) and its jCard
// contacts (RFC 7095) onto WhoisInfo.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

type rdapDomain struct {
	ObjectClassName string   `json:"objectClassName"`
	Handle          string   `json:"handle"`
	LDHName         string   `json:"ldhName"`
	UnicodeName     string   `json:"unicodeName"`
	Port43          string   `json:"port43"`
	Status          []string `json:"status"`
	Nameservers     []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	SecureDNS struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []rdapEntity `json:"entities"`
	Links    []rdapLink   `json:"links"`
}

type rdapEntity struct {
	Handle    string   `json:"handle"`
	Roles     []string `json:"roles"`
	PublicIDs []struct {
		Type       string `json:"type"`
		Identifier string `json:"identifier"`
	} `json:"publicIds"`
	VCard    []any        `json:"vcardArray"`
	Entities []rdapEntity `json:"entities"`
	Links    []rdapLink   `json:"links"`
}

type rdapLink struct {
	Rel  string `json:"rel"`
	Type string `json:"type"`
	Href string `json:"href"`
}

// ParseRDAP converts a single RDAP domain response to a WhoisInfo. Values the
// server has redacted ("REDACTED FOR PRIVACY") are left blank.
func ParseRDAP(body []byte) (*WhoisInfo, error) {
	d, err := decodeRDAP(body)
	if err != nil {
		return nil, err
	}
	return d.toWhoisInfo(), nil
}

func decodeRDAP(body []byte) (*rdapDomain, error) {
	var d rdapDomain
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRDAP, err)
	}
	if d.ObjectClassName != "domain" || d.LDHName == "" && d.UnicodeName == "" {
		return nil, fmt.Errorf("%w: not a domain object", ErrInvalidRDAP)
	}
	return &d, nil
}

// registrarLink returns the URL of the registrar's RDAP record for the same
// domain, or "" if the registry does not link to one.
func (d *rdapDomain) registrarLink() string {
	for _, l := range d.Links {
		if l.Rel == "related" && strings.HasPrefix(l.Type, "application/rdap+json") &&
			strings.HasPrefix(l.Href, "https://") && strings.Contains(l.Href, "/domain/") {
			return l.Href
		}
	}
	return ""
}

func (d *rdapDomain) toWhoisInfo() *WhoisInfo {
	info := &WhoisInfo{Domain: d.domain()}
	for _, e := range d.Entities {
		for _, role := range e.Roles {
			switch role {
			case "registrar":
				info.Registrar = mergeContact(info.Registrar, e.registrar())
			case "registrant":
				info.Registrant = mergeContact(info.Registrant, e.contact())
			case "administrative":
				info.Administrative = mergeContact(info.Administrative, e.contact())
			case "technical":
				info.Technical = mergeContact(info.Technical, e.contact())
			case "billing":
				info.Billing = mergeContact(info.Billing, e.contact())
			}
		}
	}
	return info
}

func (d *rdapDomain) domain() *Domain {
	name := d.UnicodeName
	if name == "" {
		name = d.LDHName
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	out := &Domain{
		ID:          rdapValue(d.Handle),
		Domain:      name,
		Punycode:    name,
		WhoisServer: d.Port43,
		DNSSec:      d.SecureDNS.DelegationSigned,
	}
	if ascii, err := idna.ToASCII(name); err == nil {
		out.Punycode = ascii
	}
	out.Name = out.Punycode
	if i := strings.LastIndex(out.Punycode, "."); i > 0 {
		out.Name, out.Extension = out.Punycode[:i], out.Punycode[i+1:]
	}
	for _, s := range d.Status {
		out.Status = append(out.Status, eppStatus(s))
	}
	for _, ns := range d.Nameservers {
		if h := strings.ToLower(strings.TrimSuffix(ns.LDHName, ".")); h != "" {
			out.NameServers = append(out.NameServers, h)
		}
	}
	registrarExpiration := ""
	for _, e := range d.Events {
		switch e.Action {
		case "registration":
			out.CreatedDate = e.Date
		case "last changed":
			out.UpdatedDate = e.Date
		case "expiration":
			out.ExpirationDate = e.Date
		case "registrar expiration":
			registrarExpiration = e.Date
		}
	}
	fillString(&out.ExpirationDate, registrarExpiration)
	return out
}

// eppStatus converts an RDAP status ("client transfer prohibited") to the EPP
// code WHOIS uses ("clientTransferProhibited"), per RFC 8056.
func eppStatus(s string) string {
	words := strings.Fields(s)
	if len(words) == 1 && strings.EqualFold(words[0], "active") {
		return "ok"
	}
	for i, w := range words {
		if i > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, "")
}

// registrar is like contact, but identified by its IANA ID and reachable via
// its nested abuse contact — the same details WHOIS reports for a registrar.
func (e *rdapEntity) registrar() *Contact {
	c := e.vcard()
	c.ID = rdapValue(e.Handle)
	for _, id := range e.PublicIDs {
		if id.Type == "IANA Registrar ID" && id.Identifier != "" {
			c.ID = id.Identifier
		}
	}
	fillString(&c.Name, c.Organization)
	if c.Organization == c.Name {
		c.Organization = ""
	}
	for _, sub := range e.Entities {
		for _, role := range sub.Roles {
			if role != "abuse" {
				continue
			}
			abuse := sub.vcard()
			c = mergeContact(c, &Contact{Phone: abuse.Phone, PhoneExt: abuse.PhoneExt, Email: abuse.Email})
		}
	}
	for _, l := range e.Links {
		// Some registries put the registrar's RDAP endpoint here instead of
		// its website.
		if u, err := url.Parse(l.Href); l.Rel == "about" && err == nil && !strings.HasPrefix(u.Host, "rdap.") {
			fillString(&c.ReferralURL, l.Href)
		}
	}
	if isEmptyContact(c) {
		return nil
	}
	return c
}

func (e *rdapEntity) contact() *Contact {
	c := e.vcard()
	c.ID = rdapValue(e.Handle)
	if isEmptyContact(c) {
		return nil
	}
	return c
}

// vcard reads the entity's jCard: ["vcard", [[name, params, type, value...], ...]].
// Anything malformed is skipped. The first value of each kind wins.
func (e *rdapEntity) vcard() *Contact {
	c := &Contact{}
	if len(e.VCard) < 2 {
		return c
	}
	props, _ := e.VCard[1].([]any)
	for _, p := range props {
		prop, _ := p.([]any)
		if len(prop) < 4 {
			continue
		}
		name, _ := prop[0].(string)
		params, _ := prop[1].(map[string]any)
		text := rdapValue(jcardText(prop[3]))
		switch strings.ToLower(name) {
		case "fn":
			fillString(&c.Name, text)
		case "org":
			fillString(&c.Organization, text)
		case "email":
			fillString(&c.Email, strings.ToLower(strings.TrimPrefix(text, "mailto:")))
		case "url":
			fillString(&c.ReferralURL, text)
		case "tel":
			number, ext, _ := strings.Cut(strings.TrimPrefix(text, "tel:"), ";ext=")
			if hasTelType(params["type"], "fax") {
				if c.Fax == "" {
					c.Fax, c.FaxExt = number, ext
				}
			} else if c.Phone == "" {
				c.Phone, c.PhoneExt = number, ext
			}
		case "adr":
			setAddress(c, params, prop[3])
		}
	}
	return c
}

// setAddress maps a jCard adr value: [pobox, extended, street, locality,
// region, postal code, country]. Unstructured addresses use the label
// parameter instead; the country code is in the cc parameter (RFC 8605).
func setAddress(c *Contact, params map[string]any, value any) {
	parts, _ := value.([]any)
	at := func(i int) string {
		if i >= len(parts) {
			return ""
		}
		return rdapValue(jcardText(parts[i]))
	}
	var street []string
	for i := 0; i < 3; i++ {
		if s := at(i); s != "" {
			street = append(street, s)
		}
	}
	if len(street) == 0 {
		label, _ := params["label"].(string)
		for _, line := range strings.Split(label, "\n") {
			if s := rdapValue(line); s != "" {
				street = append(street, s)
			}
		}
	}
	fillString(&c.Street, strings.Join(street, ", "))
	fillString(&c.City, at(3))
	fillString(&c.Province, at(4))
	fillString(&c.PostalCode, at(5))
	cc, _ := params["cc"].(string)
	fillString(&c.Country, rdapValue(cc))
	fillString(&c.Country, at(6))
}

// jcardText flattens a jCard value, which is a string or a list of strings.
func jcardText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case []any:
		var parts []string
		for _, p := range v {
			if s, _ := p.(string); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

// hasTelType reports whether a jCard type parameter (string or list) is want.
func hasTelType(v any, want string) bool {
	switch v := v.(type) {
	case string:
		return strings.EqualFold(v, want)
	case []any:
		for _, t := range v {
			if hasTelType(t, want) {
				return true
			}
		}
	}
	return false
}

// rdapValue trims s and blanks out placeholders. RDAP servers mark withheld
// fields with text starting "redacted" ("REDACTED FOR PRIVACY",
// "redacted@nominet.uk").
func rdapValue(s string) string {
	s = strings.TrimSpace(s)
	if isHardPlaceholder(s) || strings.HasPrefix(strings.ToLower(s), "redacted") {
		return ""
	}
	return s
}
