package whois

// extract_domain.go: pulls Domain info (name, status, nameservers, dates,
// dnssec, etc.) from the AST. Includes the .ee/.tk fallbacks for promoting
// bare contact-name nodes into Domain.Name and the nameserver-section
// updateddate override.

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

// changeLogEntry matches a .il change log line, "<who> AT <where> 20181216
// (Changed)". The registry lists every change, oldest first.
var changeLogEntry = regexp.MustCompile(`^\S+ AT \S+ (\d{8})\b`)

// changeLogDate returns the date of a change log entry, or value unchanged if
// it is not one.
func changeLogDate(value string) string {
	if m := changeLogEntry.FindStringSubmatch(value); m != nil {
		return m[1]
	}
	return value
}

// extractDomain extracts domain information from the AST
func extractDomain(ast *AST) *Domain {
	domain := &Domain{}
	nameServers := []string{}
	statuses := []string{}

	// Build a set of node "fingerprints" (line + key + value) that came from
	// non-Domain sections. Used to filter status leaks: .ua's contact section
	// has its own "status: ok" / "status: linked" lines that should NOT be
	// counted as Domain.Status. We can't simply iterate sections because the
	// existing field-extraction logic assumes the flat ast.Nodes view.
	statusFromNonDomain := map[string]bool{}
	for _, section := range ast.Sections {
		// Only filter status leaks from contact-role sections (.ua puts
		// "status: ok" inside Registrant/Admin/Tech). Registrar/Unknown
		// sections legitimately carry "Domain Status" lines (.name format).
		if section.Type != SectionRegistrant && section.Type != SectionAdministrative &&
			section.Type != SectionTechnical && section.Type != SectionBilling &&
			section.Type != SectionContact {
			continue
		}
		for _, n := range section.Nodes {
			if n.FieldCategory == CategoryDomain && n.FieldName == "status" {
				// Only filter the .ua-style sentinel values. Real status
				// codes ("clientTransferProhibited" etc) inside a contact
				// section — .kr's English block lives in a Registrant-typed
				// section — must still be honored.
				v := strings.ToLower(strings.TrimSpace(n.Value))
				if v == "ok" || v == "linked" {
					key := fmt.Sprintf("%d|%s|%s", n.Line, n.Key, n.Value)
					statusFromNonDomain[key] = true
				}
			}
		}
	}

	// .it / similar formats put a "Last Update:" line inside every contact
	// section in addition to the canonical one in the Domain header. Because
	// the flat ast.Nodes view does not preserve section ownership, the contact
	// section's value would otherwise overwrite the Domain section's value via
	// the loop below. Build a set of date nodes that came from the Domain
	// section so the loop can prefer those over equally-typed nodes coming
	// from contact sections.
	domainSectionDateNode := map[string]bool{}
	for _, section := range ast.Sections {
		if section.Type != SectionDomain {
			continue
		}
		for _, n := range section.Nodes {
			if n.FieldCategory != CategoryDomain {
				continue
			}
			if n.FieldName != "createddate" && n.FieldName != "updateddate" && n.FieldName != "expirationdate" {
				continue
			}
			fp := fmt.Sprintf("%d|%s|%s|%s", n.Line, n.FieldName, n.Key, n.Value)
			domainSectionDateNode[fp] = true
		}
	}
	// dateLockedFromDomain tracks which date fields have already been
	// populated by a node coming from the Domain section. Once set, later
	// nodes (typically from contact sections) cannot overwrite them.
	dateLockedFromDomain := map[string]bool{}

	// Process all nodes with domain category
	for _, node := range ast.Nodes {
		if node.FieldCategory != "domain" {
			continue
		}
		if node.FieldName == "status" {
			fp := fmt.Sprintf("%d|%s|%s", node.Line, node.Key, node.Value)
			if statusFromNonDomain[fp] {
				continue
			}
		}

		value := strings.TrimSpace(node.Value)
		switch node.FieldName {
		case "createddate", "expirationdate":
			// .tr ends the sentence: "2001-Aug-23.". Leave .kr's "2007. 03. 02."
			// alone, where the dots are part of the date.
			if strings.Count(value, ".") == 1 {
				value = strings.TrimSuffix(value, ".")
			}
		case "updateddate":
			value = changeLogDate(value)
		}
		if value == "" {
			continue
		}

		switch node.FieldName {
		case "name":
			// First occurrence wins. Some IDN files emit two "Domain Name:"
			// lines (simplified-Chinese and traditional-Chinese forms);
			// the fixture expects the first one.
			if domain.Domain != "" {
				continue
			}
			// Normalize to lowercase
			value = strings.ToLower(value)
			// .se appends the unicode form in parens: "xn--fl-fka.se (föl.se)" — drop it
			if idx := strings.Index(value, " ("); idx > 0 {
				value = value[:idx]
			}
			// .tk: "google.tk is Active" — strip the trailing status phrase
			if idx := strings.Index(value, " is "); idx > 0 {
				rest := strings.TrimSpace(value[idx+4:])
				value = value[:idx]
				if rest != "" {
					// title-case the inferred status (.tk uses "active" → "Active")
					if len(rest) > 0 {
						rest = strings.ToUpper(rest[:1]) + rest[1:]
					}
					statuses = append(statuses, rest)
				}
			}
			// Domain preserves the source representation (ASCII or Unicode);
			// Punycode is the canonical ASCII form. For an already-ASCII
			// input both are equal; for a Unicode input Domain stays as
			// the original characters and Punycode becomes xn--*.
			domain.Domain = value
			if ascii, err := idna.ToASCII(value); err == nil {
				domain.Punycode = ascii
			} else {
				domain.Punycode = value
			}
			// Split into name and extension on the PUNYCODE form so the
			// extension matches the test fixtures (which expect "xn--fiqs8s"
			// for .中国 etc).
			split := domain.Punycode
			parts := strings.Split(split, ".")
			if len(parts) >= 2 {
				domain.Extension = parts[len(parts)-1]
				domain.Name = strings.Join(parts[:len(parts)-1], ".")
			} else {
				// Single-label domain (IANA TLD records: "domain: COM")
				domain.Name = split
			}

		case "id":
			domain.ID = value

		case "whoisserver":
			domain.WhoisServer = value

		case "nameserver":
			// Normalize to lowercase
			value = strings.ToLower(value)
			// Some formats include IP addresses on the same line, take only the first part
			parts := strings.Fields(value)
			if len(parts) > 0 && !isIPAddress(parts[0]) {
				ns := parts[0]
				// Strip trailing dots from nameservers (.pl format)
				ns = strings.TrimSuffix(ns, ".")
				// Skip handle IDs (like "nsl69982-frnic") - they end with -REGISTRY,
				// hostnames that don't look real, and the apex domain itself (.dk
				// emits "DNS: <domain>" alongside the real "Hostname:" entries).
				if !strings.HasSuffix(ns, "-frnic") && !strings.HasSuffix(ns, "-arin") &&
					!strings.HasSuffix(ns, "-ripe") && !strings.HasSuffix(ns, "-apnic") &&
					looksLikeHostname(ns) && ns != domain.Domain {
					nameServers = append(nameServers, ns)
				}
			}

		case "status":
			// Check if value contains comma-separated statuses (.tw format)
			if strings.Contains(value, ",") {
				// Split by comma and process each
				parts := strings.Split(value, ",")
				for _, part := range parts {
					status := extractStatusCode(strings.TrimSpace(part))
					if status != "" {
						statuses = append(statuses, status)
					}
				}
			} else {
				// Single status value
				status := extractStatusCode(value)
				if status != "" {
					statuses = append(statuses, status)
				}
			}

		case "dnssec":
			lower := strings.ToLower(value)
			lowerKey := strings.ToLower(node.Key)
			// Check for true values
			// For .wf/.fr format, if dsl-id field is present, DNSSEC is enabled
			domain.DNSSec = lower == "signed" ||
			                lower == "yes" ||
			                lower == "signeddelegation" ||
			                lower == "signed delegation" || // .dk format
			                (strings.Contains(lower, "signed") && !strings.Contains(lower, "unsigned")) ||
			                lowerKey == "dsl-id" || strings.Contains(lowerKey, "dsl-id")

		case "createddate":
			fp := fmt.Sprintf("%d|%s|%s|%s", node.Line, node.FieldName, node.Key, node.Value)
			fromDomainSection := domainSectionDateNode[fp]
			if domain.CreatedDate == "" {
				domain.CreatedDate = value
				if fromDomainSection {
					dateLockedFromDomain["createddate"] = true
				}
			}

		case "updateddate":
			// Some formats like .fr append email addresses — strip them
			// e.g. "2015-03-20T21:13:41Z nic@nic.fr"
			if strings.Contains(value, "@") {
				parts := strings.Fields(value)
				if len(parts) > 0 {
					value = parts[0]
				}
			}
			// Prefer "last-update" over "changed" field. Only set if not
			// already set, OR if this is a "last-update" key replacing
			// whatever "changed" wrote earlier. But never let a node from a
			// contact section overwrite a value already taken from the
			// Domain section — .it puts a per-contact "Last Update" line
			// inside every contact block that points at the contact's last
			// edit, not the domain's.
			lowerKey := strings.ToLower(node.Key)
			fp := fmt.Sprintf("%d|%s|%s|%s", node.Line, node.FieldName, node.Key, node.Value)
			fromDomainSection := domainSectionDateNode[fp]
			if dateLockedFromDomain["updateddate"] && !fromDomainSection {
				break
			}
			// A change log lists every change, so the latest one counts.
			newerChange := value != node.Value && changeLogDate(node.Value) == value && value > domain.UpdatedDate
			if domain.UpdatedDate == "" || newerChange || strings.Contains(lowerKey, "last-update") || strings.Contains(lowerKey, "last update") {
				domain.UpdatedDate = value
				if fromDomainSection {
					dateLockedFromDomain["updateddate"] = true
				}
			}

		case "expirationdate":
			fp := fmt.Sprintf("%d|%s|%s|%s", node.Line, node.FieldName, node.Key, node.Value)
			fromDomainSection := domainSectionDateNode[fp]
			if domain.ExpirationDate == "" {
				domain.ExpirationDate = value
				if fromDomainSection {
					dateLockedFromDomain["expirationdate"] = true
				}
			}
		}
	}

	if len(nameServers) > 0 {
		domain.NameServers = deduplicate(nameServers)
	}
	if len(statuses) > 0 {
		domain.Status = deduplicate(statuses)
	}

	// .ee fallback: if Domain.Name is still empty, the .ee format puts the bare
	// "name: <domain>" line inside the Domain section as a contact-classified node
	// (because "name" matches contactMap). Promote it.
	if domain.Domain == "" {
		for _, section := range ast.Sections {
			if section.Type != SectionDomain {
				continue
			}
			for _, node := range section.Nodes {
				if node.FieldCategory == "contact" && node.FieldName == "name" {
					value := strings.ToLower(strings.TrimSpace(node.Value))
					if value == "" {
						continue
					}
					domain.Domain = value
					domain.Punycode = value
					parts := strings.Split(value, ".")
					if len(parts) >= 2 {
						domain.Extension = parts[len(parts)-1]
						domain.Name = strings.Join(parts[:len(parts)-1], ".")
					}
					break
				}
			}
			if domain.Domain != "" {
				break
			}
		}
	}

	// .ee quirk: the canonical record-update timestamp lives in the "changed:" line
	// inside the *name-server* section, not the Domain section. Find the section
	// that contains nameserver nodes; if it carries an updateddate, prefer that
	// (the *last* one, since .ee can have multiple). This also gives the correct
	// answer for .at where nameservers and the chosen "changed" both live in the
	// Domain section.
	//
	// Skip the override when the nameserver-bearing section is a CONTACT section
	// (Registrant/Admin/Tech/Billing) — .it merges its registrar nameserver lines
	// into a contact section whose own "Last Update" line refers to that
	// contact's edit history, not the domain's. Only Domain / Unknown / Registrar
	// nameserver sections produce a trustworthy updateddate.
	var nsUpdated string
	for _, section := range ast.Sections {
		// Skip contact sections — see comment above for the .it rationale.
		if section.Type == SectionRegistrant || section.Type == SectionAdministrative ||
			section.Type == SectionTechnical || section.Type == SectionBilling ||
			section.Type == SectionContact {
			continue
		}
		hasNs := false
		for _, node := range section.Nodes {
			if node.FieldCategory == "domain" && node.FieldName == "nameserver" {
				hasNs = true
				break
			}
		}
		if !hasNs {
			continue
		}
		for _, node := range section.Nodes {
			if node.FieldCategory != "domain" || node.FieldName != "updateddate" {
				continue
			}
			value := changeLogDate(strings.TrimSpace(node.Value))
			if value == "" {
				continue
			}
			nsUpdated = value
		}
		// Use the FIRST nameserver-bearing section that yields an updateddate.
		// .ee has only one such section; com_rockcreekcc has two and the first
		// (Domain) carries the canonical timestamp with timezone.
		if nsUpdated != "" {
			break
		}
	}
	if nsUpdated != "" {
		domain.UpdatedDate = nsUpdated
	}

	// Return nil if domain has no meaningful data
	if domain.Domain == "" && domain.ID == "" && len(domain.NameServers) == 0 {
		return nil
	}

	return domain
}
