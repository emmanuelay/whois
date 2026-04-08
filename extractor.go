package whois

import "strings"

// Extract converts an AST to a WhoisInfo structure by extracting structured data
func Extract(ast *AST) *WhoisInfo {
	if ast == nil {
		return nil
	}

	info := &WhoisInfo{}

	// Create domain section
	info.Domain = extractDomain(ast)

	// Extract contacts from sections
	info.Registrar = extractRegistrar(ast)
	info.Registrant = extractContact(ast, SectionRegistrant)
	info.Administrative = extractContact(ast, SectionAdministrative)
	info.Technical = extractContact(ast, SectionTechnical)
	info.Billing = extractContact(ast, SectionBilling)

	// Special handling for registrant organization fields
	for _, node := range ast.Nodes {
		// .br format: "owner" field contains registrant organization
		if node.FieldCategory == "registrantorg" && node.FieldName == "organization" {
			if info.Registrant == nil {
				info.Registrant = &Contact{}
			}
			if info.Registrant.Organization == "" {
				info.Registrant.Organization = strings.TrimSpace(node.Value)
			}
		}
	}

	// Handle "registrant" field that could be either a handle reference, name, or organization
	for _, node := range ast.Nodes {
		// Check both handle and registrantorg categories
		if (node.FieldCategory == "handle" || node.FieldCategory == "registrantorg") && node.FieldName == "registrant" {
			value := strings.TrimSpace(node.Value)
			// If value looks like a handle ID (short, no spaces, contains a digit
			// like "ABC123-PERS") then it will be handled by fillContactsFromHandles
			// below. A literal short word without digits (.rs: "Individual") should
			// fall through to the name/organisation branch instead.
			if !strings.Contains(value, " ") && len(value) < 30 &&
				strings.ContainsAny(value, "0123456789") {
				continue
			}
			// It's a name or organization, not a handle
			if info.Registrant == nil {
				info.Registrant = &Contact{}
			}
			// Bare "Registrant: <value>" — what does it mean?
			//
			// The value goes to .Name OR .Organization depending on whether
			// extractContact already populated .Name from a separate field
			// like "Registrant Contact Name:" or "Registrant Name:".
			//
			//   - .au has both ("Registrant Contact Name: Domain Administrator"
			//     AND "Registrant: Google INC") → bare = Organization.
			//   - .cn has ONLY the bare line ("Registrant: Apple Inc.") → it's
			//     the Name. Test fixture explicitly leaves Organization empty.
			//   - .kr same as .cn ("Registrant: Google Korea, LLC" → Name).
			//
			// IsOrganizationName is irrelevant here; whoever wrote the WHOIS
			// chose where to put the company-looking value. We just have to
			// reflect that choice without losing data when .Name is unset.
			if info.Registrant.Name != "" {
				// Name source already exists — bare value is the Organization.
				if info.Registrant.Organization == "" {
					info.Registrant.Organization = value
				}
			} else if len(value) > 3 {
				// No other Name source — bare value IS the Name.
				info.Registrant.Name = value
			}
		}
	}

	// Handle-based formats (.br, .at): Fill in missing contacts from handle references
	fillContactsFromHandles(ast, info)

	// Bare-contact-field promotion: if Registrant is still empty after the main
	// extraction, scan Domain-typed sections for unprefixed contact nodes (.jp's
	// "[Organization]", .by's "Person:" / "Email:" key-value pairs, etc.) and
	// promote them. Section-based formats (.at) keep their own contact fields
	// inside dedicated sections so this is a no-op for them.
	if info.Registrant == nil || isEmptyContact(info.Registrant) {
		for _, section := range ast.Sections {
			if section.Type != SectionDomain {
				continue
			}
			for _, node := range section.Nodes {
				if node.FieldCategory != "contact" || node.ContactType != "" {
					continue
				}
				value := strings.TrimSpace(node.Value)
				if value == "" {
					continue
				}
				if info.Registrant == nil {
					info.Registrant = &Contact{}
				}
				populateContactField(info.Registrant, node.FieldName, value)
			}
		}
	}

	// .uk format fix: Move misclassified URL from contact to registrar
	// In .uk format, "URL:" appears after "Registrar:" but gets classified as contact
	if info.Registrar != nil && info.Registrar.ReferralURL == "" {
		// Check all contact types for a URL-only entry
		contactsToCheck := []*Contact{info.Registrant, info.Administrative, info.Technical, info.Billing}
		for _, contact := range contactsToCheck {
			if contact != nil && contact.ReferralURL != "" {
				// If this contact ONLY has a URL (no name, org, etc), it's likely misclassified
				hasOtherInfo := contact.Name != "" || contact.Organization != "" ||
					contact.Email != "" || contact.Phone != "" || contact.Street != ""
				if !hasOtherInfo {
					// Move URL to registrar and clear this contact
					info.Registrar.ReferralURL = contact.ReferralURL
					contact.ReferralURL = ""
					// If contact is now completely empty, nil it
					if isEmptyContact(contact) {
						if info.Registrant == contact {
							info.Registrant = nil
						} else if info.Administrative == contact {
							info.Administrative = nil
						} else if info.Technical == contact {
							info.Technical = nil
						} else if info.Billing == contact {
							info.Billing = nil
						}
					}
					break
				}
			}
		}
	}

	return info
}



