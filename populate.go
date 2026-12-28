package whois

// populate.go: per-field setters that store an extracted (key, value) into a
// Contact struct. Encapsulates the dedup, concatenation, normalisation, and
// placeholder-filtering rules for each Contact field.

import "strings"

// combineAddressFields combines street, postal code, city, and country into a single street field
// This is used for TLDs like .at that store these as separate fields
func combineAddressFields(contact *Contact) {
	parts := []string{}

	if contact.Street != "" {
		parts = append(parts, contact.Street)
	}
	if contact.PostalCode != "" {
		parts = append(parts, contact.PostalCode)
	}
	if contact.City != "" {
		parts = append(parts, contact.City)
	}
	if contact.Country != "" {
		parts = append(parts, contact.Country)
	}

	if len(parts) > 1 {
		// Combine all parts into street field
		contact.Street = strings.Join(parts, ", ")
		// Clear the individual fields
		contact.PostalCode = ""
		contact.City = ""
		contact.Country = ""
	}
}

// populateContactField populates a contact field based on the normalized field name.
//
// Placeholder filtering:
//
//   - Hard placeholders ("***N/A***", "N/A") are dropped EVERYWHERE — they
//     mean "this field is intentionally blank" and shouldn't pollute any slot.
//   - Soft placeholders ("Visit www.eurid.eu for webbased WHOIS.") are dropped
//     only for STRUCTURED fields like street, where the boilerplate can never
//     be a legitimate value. Other fields (name, email, organization) keep
//     the literal string because some registries (.ee) explicitly publish
//     the boilerplate AS the contact's email value.
func populateContactField(contact *Contact, fieldName, value string) {
	if isHardPlaceholder(value) {
		return
	}
	if fieldName == "street" && isSoftPlaceholder(value) {
		return
	}
	switch fieldName {
	case "id":
		// Always overwrite to allow more specific fields to win
		// (e.g., "Registrant ID" should override "Registrant Contact ID")
		contact.ID = value
	case "name":
		// Concatenate multiple name fields with space separator (.hk format has given/family names).
		// But:
		//   - Skip if the new value is already part of the existing name (dedup duplicates).
		//   - Overwrite if the existing value looks like a handle id (.sk).
		switch {
		case contact.Name == "":
			contact.Name = value
		case LooksLikeStaleHandleName(contact.Name):
			// existing value looks like a stale handle id — overwrite with the real name
			contact.Name = value
		case contact.Name == value:
			// exact duplicate — skip
		default:
			contact.Name += " " + value
		}
	case "organization":
		// .tw format may emit multiple Organization lines (e.g. Chinese name then
		// English name) which the test expects joined with ", ".
		if contact.Organization == "" {
			contact.Organization = value
		} else if contact.Organization != value && !strings.Contains(contact.Organization, value) {
			contact.Organization += ", " + value
		}
	case "street":
		if contact.Street == "" {
			contact.Street = value
		} else {
			contact.Street += ", " + value
		}
	case "city":
		contact.City = value
	case "province":
		contact.Province = value
	case "postalcode":
		contact.PostalCode = value
	case "country":
		contact.Country = value
	case "phone":
		// First-occurrence wins for Phone. Second phone-class field is
		// optimistically promoted to Fax — needed by .tw/.edu positional
		// formats that emit two unkeyed phone-shaped lines per contact
		// without a Fax key. The "fax" case below treats explicit Fax as
		// authoritative and overwrites this auto-promotion (.cx has both
		// "Registrar Phone:" and "Registrar Fax:" — explicit Fax wins).
		if contact.Phone == "" {
			contact.Phone = value
		} else if contact.Fax == "" {
			contact.Fax = value
		}
	case "phoneext":
		contact.PhoneExt = value
	case "fax":
		// Explicit Fax field wins over the optimistic second-phone auto-
		// promotion above. If a registrar has both "Phone:" and "Fax:"
		// keys, the Fax: value is authoritative.
		contact.Fax = value
	case "faxext":
		contact.FaxExt = value
	case "email":
		// .hk format may have "Email: xxx" format - extract just the email
		if strings.HasPrefix(strings.ToLower(value), "email:") {
			value = strings.TrimSpace(strings.TrimPrefix(value, "Email:"))
			value = strings.TrimSpace(strings.TrimPrefix(value, "email:"))
		}

		// .bo writes "user en example.com" to deter harvesters.
		if parts := strings.Fields(value); len(parts) == 3 && parts[1] == "en" && looksLikeHostname(parts[2]) {
			value = parts[0] + "@" + parts[2]
		}

		// .tw/.edu format may have "Name  email@example.com" format
		// Also handles comma-separated email lists (.ch format)
		if strings.Contains(value, "@") {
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
			if len(emails) > 0 {
				if contact.Email == "" {
					contact.Email = strings.Join(emails, ", ")
				}
				if firstEmailIdx > 0 && contact.Name == "" {
					// Preserve original spacing (e.g. .tw "Alvin  Chen" with double space)
					// by slicing the original string up to the first email token instead
					// of using strings.Fields → Join (which collapses runs of whitespace).
					firstEmailTok := parts[firstEmailIdx]
					if idx := strings.Index(value, firstEmailTok); idx > 0 {
						namePart := strings.TrimRight(value[:idx], " \t")
						if namePart != "" {
							contact.Name = namePart
						}
					}
				}
				return
			}
		}

		// Normalize boilerplate text to lowercase. If the value contains no '@'
		// it isn't a real address — it's a placeholder ("Please contact ...",
		// "REDACTED FOR PRIVACY", "Redacted | EU registrar", etc.) — so just
		// lowercase the whole thing.
		if !strings.Contains(value, "@") {
			value = strings.ToLower(value)
		} else if len(value) > 50 {
			value = strings.ToLower(value)
		}
		if contact.Email == "" {
			contact.Email = value
		}
	case "url", "referralurl":
		contact.ReferralURL = value
	}
}

// isEmptyContact checks if a contact has no meaningful data
// isEmptyContact returns true when a contact carries no meaningful data.
// Single canonical version — there used to be two (`isEmptyContact` and
// `isContactEmpty`) with different field lists. The strict union-of-fields
// version is correct because PhoneExt/FaxExt/ReferralURL alone shouldn't
// keep an otherwise-empty contact alive in WhoisInfo.
