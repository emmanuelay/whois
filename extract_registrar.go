package whois

// extract_registrar.go: pulls Registrar contact info from the AST. Prefers a
// dedicated Registrar section if one exists (and is not redacted-only) and
// otherwise falls back to scanning all registrar-categorised nodes.

import (
	"fmt"
	"regexp"
	"strings"
)

// nameWithURL matches a name followed by its website in parentheses. The space
// is required: .kr's "Whois Corp.(http://whois.co.kr)" is a name.
var nameWithURL = regexp.MustCompile(`^(.+?) \((https?://[^)\s]+)\)$`)

// extractRegistrar extracts registrar information from the AST
func extractRegistrar(ast *AST) *Contact {
	contact := &Contact{}

	// Track nodes that the SectionRegistrar branch already consumed so the
	// global-node scan below doesn't re-process them. Without this filter,
	// the global scan would re-visit the same nodes and append duplicates
	// to fields that accumulate (Street appends with ",", phone gets
	// auto-promoted to Fax on second occurrence).
	consumedFromSection := map[string]bool{}
	markConsumed := func(s Section) {
		for _, n := range s.Nodes {
			fp := fmt.Sprintf("%d|%s|%s", n.Line, n.Key, n.Value)
			consumedFromSection[fp] = true
		}
	}

	// Try to find a Registrar section first — but skip ones whose values are
	// redacted/tiered-access placeholders (com_rockcreekcc.com keeps the real
	// registrar info in the Domain section).
	//
	// Also skip "phantom" Registrar sections that inferSectionType produced
	// from a stray boilerplate line like "Accredited Registrar, contact us at"
	// — these contain no real fields and would otherwise short-circuit the
	// global-node scan that holds the actual Registrar / Registrar URL /
	// Registrar IANA ID lines (commonly found in the Domain section of
	// gTLD records).
	for _, section := range ast.Sections {
		if section.Type != SectionRegistrar {
			continue
		}
		looksRedacted := false
		for _, n := range section.Nodes {
			lowerVal := strings.ToLower(n.Value)
			if strings.Contains(lowerVal, "redacted for privacy") ||
				strings.Contains(lowerVal, "tieredaccess.com") {
				looksRedacted = true
				break
			}
		}
		if looksRedacted {
			break // fall through to global-node scan
		}
		if c := extractContactFromSection(section); c != nil {
			// Use the section result as the base, but DO NOT return early —
			// fall through to the global-node scan to augment any fields
			// that live in other sections (qkmedica.com puts the registrar
			// Name / IANA ID / URL in the Domain section while the Abuse
			// Contact phone/email end up in this Registrar-typed section).
			contact = c
			markConsumed(section)
		}
		break
	}

	// If a (redacted) Registrar section exists, prefer its URL even though we
	// don't trust its name/phone/email — the URL there is the actual one.
	for _, section := range ast.Sections {
		if section.Type != SectionRegistrar {
			continue
		}
		for _, n := range section.Nodes {
			if n.FieldCategory == "registrar" && n.FieldName == "url" {
				v := strings.TrimSpace(n.Value)
				if v != "" && contact.ReferralURL == "" {
					contact.ReferralURL = v
				}
			}
		}
	}

	// Otherwise, look for registrar fields in all nodes
	for _, node := range ast.Nodes {
		if node.FieldCategory != "registrar" {
			continue
		}
		fp := fmt.Sprintf("%d|%s|%s", node.Line, node.Key, node.Value)
		if consumedFromSection[fp] {
			continue
		}

		value := strings.TrimSpace(node.Value)
		if value == "" {
			continue
		}

		switch node.FieldName {
		case "name":
			// Skip pure URLs, and drop the link to the registry's own page
			// from .at's "Name ( https://nic.at/registrar/N )". .kr's
			// "Whois Corp.(http://whois.co.kr)" is the canonical name.
			lowerVal := strings.ToLower(value)
			if strings.HasPrefix(lowerVal, "http://") || strings.HasPrefix(lowerVal, "https://") {
				continue
			}
			if idx := strings.Index(value, " ( http"); idx > 0 {
				value = strings.TrimSpace(value[:idx])
			}
			// Only set if not already set (prefer first occurrence)
			if contact.Name == "" {
				contact.Name = value
			}
		case "id":
			// Older CentralNic records also give the registry's own ID, first.
			if contact.ID == "" || strings.Contains(strings.ToLower(node.Key), "iana id") {
				contact.ID = value
			}
		case "url":
			if contact.ReferralURL == "" {
				contact.ReferralURL = value
			}
		case "email":
			// .tw/.edu format may have "Name  email@example.com" format
			// Extract name and email separately
			if strings.Contains(value, "@") {
				// Collect all email-like tokens (handles comma-separated lists, e.g.
				// .ch: "support-en@support.gandi.net, support-fr@support.gandi.net")
				parts := strings.Fields(value)
				var emails []string
				firstEmailIdx := -1
				for i, part := range parts {
					cleaned := strings.ToLower(strings.Trim(part, ",;"))
					if strings.Contains(cleaned, "@") {
						emails = append(emails, cleaned)
						if firstEmailIdx == -1 {
							firstEmailIdx = i
						}
					}
				}
				if len(emails) > 0 && contact.Email == "" {
					contact.Email = strings.Join(emails, ", ")
				}
				// Everything before the first email token is the name
				if firstEmailIdx > 0 && contact.Name == "" {
					namePart := strings.TrimSpace(strings.Join(parts[:firstEmailIdx], " "))
					if namePart != "" {
						contact.Name = namePart
					}
				}
			} else if contact.Email == "" {
				contact.Email = value
			}
		case "phone":
			// First-occurrence wins. Second phone is optimistically promoted
			// to Fax (.tw/.edu unkeyed positional formats); explicit Fax in
			// the case below wins over the auto-promotion (.cx).
			if contact.Phone == "" {
				contact.Phone = value
			} else if contact.Fax == "" {
				contact.Fax = value
			}
		case "street":
			// Combine multiple street/address fields with comma separator (.fr, .wf, .yt, .tf formats)
			if contact.Street == "" {
				contact.Street = value
			} else {
				contact.Street += ", " + value
			}
		case "city":
			if contact.City == "" {
				contact.City = value
			}
		case "postalcode":
			if contact.PostalCode == "" {
				contact.PostalCode = value
			}
		case "province":
			if contact.Province == "" {
				contact.Province = value
			}
		case "country":
			if contact.Country == "" {
				contact.Country = value
			}
		case "fax":
			// Explicit Fax key always wins over the auto-promoted phone above.
			contact.Fax = value
		}
	}

	// .gg: "Example Inc. (http://www.example.com)"
	if m := nameWithURL.FindStringSubmatch(contact.Name); m != nil {
		contact.Name = m[1]
		if contact.ReferralURL == "" {
			contact.ReferralURL = m[2]
		}
	}

	// Return nil if no registrar data found
	if contact.Name == "" && contact.ID == "" && contact.Email == "" && contact.Country == "" {
		return nil
	}

	return contact
}
