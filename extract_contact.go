package whois

// extract_contact.go: pulls Registrant/Administrative/Technical/Billing
// contacts from the AST. Handles two paths:
//
//   1. Section-based: a Section is already typed by sections.go, just walk
//      its nodes via extractContactFromSection.
//   2. Handle-based: scan all sections for handle nodes and resolve them via
//      fillContactsFromHandles (used by .at, .br, .jp etc).

import "strings"

// fillContactsFromHandles populates missing contacts using handle references
// This handles formats like .br where the same contact section is referenced by multiple roles
func fillContactsFromHandles(ast *AST, info *WhoisInfo) {
	// Build a map of handle -> contact data from sections
	handleContacts := make(map[string]*Contact)
	for _, section := range ast.Sections {
		if section.Handle != "" && (section.Type == SectionRegistrant || section.Type == SectionAdministrative ||
			section.Type == SectionTechnical || section.Type == SectionBilling || section.Type == SectionContact) {
			contact := extractContactFromSection(section)
			if contact != nil {
				handleContacts[section.Handle] = contact
			}
		}
	}

	// Collect handle references from all sections. .jp puts each contact in
	// its own auto-classified section, so a single-section scan misses tech.
	handleRoles := make(map[string][]string) // handle -> []role
	// Also track ordered (role -> last handle seen) for the .jp stub fallback,
	// where the same role can appear multiple times and the LAST one is primary.
	lastHandleForRole := make(map[string]string)
	for _, section := range ast.Sections {
		for _, node := range section.Nodes {
			if node.FieldCategory == "handle" {
				handleRoles[node.Value] = append(handleRoles[node.Value], node.FieldName)
				lastHandleForRole[node.FieldName] = node.Value
			}
		}
	}

	// Determine TLD-specific behavior
	// .at: same handle for multiple roles → only highest priority contact
	// .br: same handle for multiple roles → all contacts with same data
	tld := ""
	if info.Domain != nil {
		tld = strings.ToLower(info.Domain.Extension)
	}
	useHighestPriorityOnly := (tld == "at")

	// Fill in contacts for each role that references a handle
	for handle, roles := range handleRoles {
		contactData, exists := handleContacts[handle]
		if !exists {
			continue // already handled in the .jp stub loop above
		}

		// Determine which roles to fill based on TLD behavior
		rolesToFill := roles
		if useHighestPriorityOnly && len(roles) > 1 {
			// For .at: only use highest priority role when handle used for multiple roles
			highestPriorityRole := getHighestPriorityRole(roles)
			rolesToFill = []string{highestPriorityRole}
		}

		// Fill in contacts for each role
		for _, role := range rolesToFill {
			switch role {
			case "registrant":
				if info.Registrant == nil {
					info.Registrant = &Contact{}
				}
				// Merge contact data (preserve existing organization from "owner" field)
				mergeContactData(info.Registrant, contactData, true)
			case "admin":
				if info.Administrative == nil || isEmptyContact(info.Administrative) {
					info.Administrative = copyContact(contactData)
				}
			case "tech":
				if info.Technical == nil || isEmptyContact(info.Technical) {
					info.Technical = copyContact(contactData)
				}
			case "billing":
				if info.Billing == nil || isEmptyContact(info.Billing) {
					info.Billing = copyContact(contactData)
				}
			}
		}
	}

	// .jp bracketed-format fallback: if a role still has only an unresolved
	// handle (no Section to draw data from), surface it as a stub Contact.ID
	// so the role isn't lost entirely. Uses the LAST occurrence per role
	// (jp_titech.ac.jp lists three "[Technical Contact]" lines and the last
	// is primary).
	for role, handle := range lastHandleForRole {
		if _, resolved := handleContacts[handle]; resolved {
			continue
		}
		// Skip if any OTHER handle for the same role IS resolved — that
		// resolved one is the canonical contact, the unresolved handle is
		// a duplicate (.pm/.tf/.wf/.yt have a second admin-c/tech-c whose
		// handle has no body section).
		anyResolved := false
		for _, h := range handleRoles[handle] {
			_ = h
		}
		for h, rs := range handleContacts {
			if h == handle {
				continue
			}
			_ = rs
			for _, r := range handleRoles[h] {
				if r == role {
					anyResolved = true
					break
				}
			}
			if anyResolved {
				break
			}
		}
		if anyResolved {
			continue
		}
		stub := &Contact{ID: handle}
		switch role {
		case "admin":
			if info.Administrative == nil || isEmptyContact(info.Administrative) {
				info.Administrative = stub
			}
		case "tech":
			if info.Technical == nil || isEmptyContact(info.Technical) {
				info.Technical = stub
			}
		case "billing":
			if info.Billing == nil || isEmptyContact(info.Billing) {
				info.Billing = stub
			}
		}
	}
}

// getHighestPriorityRole returns the role with the highest priority from a list of roles
func getHighestPriorityRole(roles []string) string {
	if len(roles) == 0 {
		return ""
	}

	highestPriority := -1
	highestRole := ""

	for _, role := range roles {
		priority := getRolePriority(role)
		if priority > highestPriority {
			highestPriority = priority
			highestRole = role
		}
	}

	return highestRole
}

// getRolePriority is a thin wrapper around the canonical RolePriority in
// heuristics.go.
func getRolePriority(role string) int { return RolePriority(role) }

// copyContact creates a copy of a contact
func copyContact(src *Contact) *Contact {
	if src == nil {
		return nil
	}
	copy := *src
	return &copy
}

// mergeContactData merges source contact into dest, optionally preserving dest's organization
func mergeContactData(dest, src *Contact, preserveOrg bool) {
	if src == nil {
		return
	}
	if dest.ID == "" {
		dest.ID = src.ID
	}
	if dest.Name == "" {
		dest.Name = src.Name
	}
	if dest.Organization == "" || !preserveOrg {
		dest.Organization = src.Organization
	}
	if dest.Street == "" {
		dest.Street = src.Street
	}
	if dest.City == "" {
		dest.City = src.City
	}
	if dest.Province == "" {
		dest.Province = src.Province
	}
	if dest.PostalCode == "" {
		dest.PostalCode = src.PostalCode
	}
	if dest.Country == "" {
		dest.Country = src.Country
	}
	if dest.Phone == "" {
		dest.Phone = src.Phone
	}
	if dest.PhoneExt == "" {
		dest.PhoneExt = src.PhoneExt
	}
	if dest.Fax == "" {
		dest.Fax = src.Fax
	}
	if dest.FaxExt == "" {
		dest.FaxExt = src.FaxExt
	}
	if dest.Email == "" {
		dest.Email = src.Email
	}
	if dest.ReferralURL == "" {
		dest.ReferralURL = src.ReferralURL
	}
}


// extractContact extracts contact information for a specific contact type
func extractContact(ast *AST, contactType SectionType) *Contact {
	// First try to find a section with this type. If the typed section
	// yields no contact data (e.g. a .kr "Administrative" header with only
	// nameserver child nodes), fall through to the global ContactType scan
	// instead of returning nil.
	for _, section := range ast.Sections {
		if section.Type == contactType {
			if c := extractContactFromSection(section); c != nil {
				return c
			}
			break
		}
	}

	// Otherwise, look for prefixed fields in all nodes. The Section type is
	// "Administrative" / "Technical" / etc, but ContactType on individual
	// nodes uses the short "admin" / "tech" form (RoleAdmin/RoleTech).
	var normalizedType ContactRole
	switch contactType {
	case SectionRegistrant:
		normalizedType = RoleRegistrant
	case SectionAdministrative:
		normalizedType = RoleAdmin
	case SectionTechnical:
		normalizedType = RoleTech
	case SectionBilling:
		normalizedType = RoleBilling
	default:
		normalizedType = ContactRole(strings.ToLower(string(contactType)))
	}

	contact := &Contact{}

	for _, node := range ast.Nodes {
		// Only process contact category nodes with matching type
		if node.FieldCategory != CategoryContact || node.ContactType != normalizedType {
			continue
		}

		value := strings.TrimSpace(node.Value)
		if value == "" {
			continue
		}

		populateContactField(contact, node.FieldName, value)
	}

	// Return nil if no contact data found
	if isEmptyContact(contact) {
		return nil
	}

	return contact
}

// sectionTypeToRole converts a contact-bearing SectionType to the matching
// ContactRole used on individual nodes. Returns "" for sections that aren't
// contact roles (Domain, Registrar, Unknown, etc).
func sectionTypeToRole(t SectionType) ContactRole {
	switch t {
	case SectionRegistrant:
		return RoleRegistrant
	case SectionAdministrative:
		return RoleAdmin
	case SectionTechnical:
		return RoleTech
	case SectionBilling:
		return RoleBilling
	}
	return ""
}

// sectionHasExplicitAddressKeys returns true if the section contains a node
// whose original key (after lowercasing and trimming) literally references
// a city / country / postal field. The .tw/.edu positional parsers emit
// keys like "Registrant City" / "Administrative Country" with synthesised
// prefixes — those still match here, but a section that has *no* such key
// (an unkeyed positional block) will return false and stay combinable.
//
// Used by extractContactFromSection to suppress the .tw/.edu Street + City
// + Country merge for formats like .kz that emit explicit "City:" / "Country:"
// keys but legitimately leave Postal Code empty.
func sectionHasExplicitAddressKeys(section Section) bool {
	for _, n := range section.Nodes {
		k := strings.ToLower(strings.TrimSpace(n.Key))
		if k == "" {
			continue
		}
		if strings.Contains(k, "city") || strings.Contains(k, "country") ||
			strings.Contains(k, "postal") || strings.Contains(k, "zip") {
			return true
		}
	}
	return false
}

// extractContactFromSection extracts contact data from a section.
//
// When the section is typed as a specific contact role (Registrant/Admin/
// Tech/Billing), only nodes whose ContactType is empty (no role hint) or
// matches that role are pulled in. Mismatched contact-role nodes are left
// alone — extractContact("Administrative") etc will pick them up later via
// the cross-section ContactType scan. Without this filter, the Korean .kr
// format put an "Administrative Contact: Domain Administrator" node inside
// the Registrant-typed section and the registrant ended up with the wrong
// name.
func extractContactFromSection(section Section) *Contact {
	contact := &Contact{}

	if section.Handle != "" {
		contact.ID = section.Handle
	}

	sectionRole := sectionTypeToRole(section.Type)

	// .ua: drop a `*-loc` field when (a) its value is identical to its
	// non-loc twin (just a redundant copy) OR (b) the field is `person-loc`
	// / `organization-loc` and a non-loc twin already exists with an ASCII
	// value. The street/address fields keep both copies because the
	// fixture asserts the joined Latin+Cyrillic string.
	suppressLoc := map[int]bool{}
	for i, n := range section.Nodes {
		k := strings.ToLower(n.Key)
		if !strings.HasSuffix(k, "-loc") {
			continue
		}
		baseKey := strings.TrimSuffix(k, "-loc")
		v := strings.TrimSpace(n.Value)
		nameLike := baseKey == "person" || baseKey == "organization"
		for _, m := range section.Nodes {
			if strings.ToLower(m.Key) != baseKey {
				continue
			}
			mv := strings.TrimSpace(m.Value)
			if mv == v {
				suppressLoc[i] = true
				break
			}
			if nameLike && mv != "" && isASCII(mv) && !isHardPlaceholder(mv) && !isSoftPlaceholder(mv) {
				suppressLoc[i] = true
				break
			}
		}
	}

	for i, node := range section.Nodes {
		if suppressLoc[i] {
			continue
		}
		// Process contact category nodes, and also registrar nodes if this is a Registrar section
		// This handles French format where registrar sections contain both contact and registrar category fields
		if node.FieldCategory != "contact" && !(section.Type == "Registrar" && node.FieldCategory == "registrar") {
			continue
		}

		// If this section has a known contact role, skip nodes whose role
		// hint disagrees. Untyped nodes (no role hint) and nodes whose role
		// matches the section are both fine.
		if sectionRole != "" && node.ContactType != "" && node.ContactType != sectionRole {
			continue
		}

		// Registrar sections must not absorb explicitly role-tagged contact
		// nodes — qkmedica.com puts every "Registrant Foo" / "Admin Foo" /
		// "Tech Foo" line inside a section that inferSectionType labelled
		// Registrar (because "Registrar Abuse Contact Email:" was the first
		// node), and without this filter all the registrant/admin/tech
		// fields get merged into the registrar contact (and Street is
		// triplicated by populateContactField's accumulation logic).
		if section.Type == SectionRegistrar && node.ContactType != "" && node.ContactType != RoleNone {
			continue
		}

		value := strings.TrimSpace(node.Value)
		if value == "" {
			continue
		}

		populateContactField(contact, node.FieldName, value)
	}

	// Post-process: Combine address fields for section-based formats (like .at, .tw, .edu)
	// Combine if:
	// 1. .at format: city AND postal code AND no province
	// 2. .tw/.edu format: street AND city AND country, but NO postal code
	shouldCombine := false

	// .at format: has city, postal code, no province, and has a NICAT-style handle
	if contact.City != "" && contact.PostalCode != "" && contact.Province == "" {
		sectionType := section.Type
		atStyleHandle := strings.HasSuffix(strings.ToUpper(section.Handle), "-NICAT")
		if atStyleHandle || sectionType == "Zone" || sectionType == "Contact" {
			shouldCombine = true
		}
	}

	// .tw/.edu format: has street, city, country, but NO postal code.
	// This combine is for *positional* address blocks where city / country
	// were inferred from line position, not from an explicit key. .kz uses
	// real keyed fields ("City: Astana", "Country: KZ") and must NOT be
	// combined — its empty Postal Code line is just "no postal code on file",
	// not a signal to fold the rest of the address into Street.
	if contact.Street != "" && contact.City != "" && contact.Country != "" && contact.PostalCode == "" &&
		section.Type != SectionRegistrar && !sectionHasExplicitAddressKeys(section) {
		shouldCombine = true
	}

	if shouldCombine {
		combineAddressFields(contact)
	}

	if isEmptyContact(contact) {
		return nil
	}

	return contact
}

