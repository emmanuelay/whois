package whois

// classify.go: turn (key, value) pairs from the parser into a (category,
// fieldName, contactType) triple that the extractors can dispatch on.
//
// The body of classifyField is a sequence of format-specific special cases
// followed by lookups against the four field maps in field_maps.go. See
// that file's top-of-file taxonomy for which format families each TLD
// belongs to — most "// .xx format" comments below describe single-TLD
// quirks within a wider family (RIPE-RPSL, IRTLD-Block, etc).

import "strings"

// ClassifyAST is the post-parse classification pass. The parser produces a
// raw AST with only Key/Value/Line populated; this walks the tree and fills
// in FieldCategory/FieldName/ContactType on every node by calling
// classifyField. Run by Parser.Parse() between the raw-parse phase and the
// section-management phase.
//
// Why a post-pass instead of mid-parse classification:
//   - The AST becomes inspectable without classification noise. You can run
//     the parser, see exactly what it produced, and only THEN decide how to
//     interpret each field.
//   - classifyField is a pure function of (key, value). Running it as a
//     pass means a typo in field_maps.go can be fixed without touching the
//     parser at all.
//   - It removes a circular dependency: section identification used to
//     depend on classification baked into nodes, while classification lived
//     in the parser. With the post-pass split, parser → classify → sections
//     is a strict pipeline.
//
// Both ast.Nodes and section.Nodes are walked because the parser stores
// each node twice (once flat, once grouped) and they're independent copies.
func ClassifyAST(ast *AST) {
	if ast == nil {
		return
	}
	classify := func(n *ASTNode) {
		cat, field, ctype := classifyField(n.Key, n.Value)
		n.FieldCategory = cat
		n.FieldName = field
		n.ContactType = ctype
	}
	for i := range ast.Nodes {
		classify(&ast.Nodes[i])
	}
	for s := range ast.Sections {
		for i := range ast.Sections[s].Nodes {
			classify(&ast.Sections[s].Nodes[i])
		}
	}
}

// isKnownFieldKey returns true if `key` corresponds to ANY field the
// classifier recognises — for any category (domain/registrar/contact/handle).
// Used by parser.go as a narrow oracle for "is this line the start of a new
// field?" without forcing the parser to know about the FieldCategory enum.
//
// Cheap because it only consults the lookup tables, not the full classify
// logic. False negatives are acceptable (the parser will treat the line as
// a continuation, which is the conservative outcome).
func isKnownFieldKey(key string) bool {
	cat, _, _ := classifyField(key, "")
	return cat != ""
}

// isSectionHeaderKey returns true if (key, value) would be classified as a
// "sectionheader" sentinel — i.e. a line that marks the start of a new
// contact section without itself carrying data. Used by parser.go to set
// lastHeaderKey for continuation handling.
func isSectionHeaderKey(key, value string) bool {
	_, fieldName, _ := classifyField(key, value)
	return fieldName == "sectionheader"
}

// classifyField classifies a field key (and possibly its value) into a
// (category, fieldName, contactType) triple. Stateless and pure — safe to
// call as an oracle from anywhere, no side effects.
//
// Returning ("", "", "") means "this field is not relevant to any of the
// downstream extractors". The node is still stored on the AST; the
// extractors filter on FieldCategory != "" themselves.
//
// Lookup data lives in field_maps.go.
func classifyField(key string, value string) (category FieldCategory, fieldName string, contactType ContactRole) {
	lower := strings.ToLower(key)

	// .sk format: "Domain registrant: <handle>" begins a registrant section.
	// Always treat as a section header (regardless of value) so the splitter
	// correctly classifies the following Name/Org/Street block as Registrant.
	if strings.TrimSpace(lower) == "domain registrant" {
		return "contact", "sectionheader", "registrant"
	}
	// .sk format: "Authorised Registrar: <handle>" — registrar reference. Skip the
	// node so it doesn't pollute Registrar.Name with the handle id.
	if strings.TrimSpace(lower) == "authorised registrar" {
		return "", "", ""
	}

	// Full-key contact section markers must be matched BEFORE the contactPrefixes
	// loop, otherwise the "technical " prefix would strip "Technical contact" to a
	// bare "contact" token that maps to Name instead of being recognized as a
	// section header (.ee) or handle reference (.jp).
	switch strings.TrimSpace(lower) {
	case "administrative contact", "technical contact", "billing contact":
		role := map[string]ContactRole{
			"administrative contact": RoleAdmin,
			"technical contact":      RoleTech,
			"billing contact":        RoleBilling,
		}[strings.TrimSpace(lower)]
		if value == "" {
			return CategoryContact, "sectionheader", role
		}
		// Distinguish a handle id (.jp: "MS57072JP", .sk: "mmr-170347") from a
		// literal name (.rs: "Individual") via the canonical heuristic.
		if LooksLikeHandleID(value) {
			return CategoryHandle, string(role), ""
		}
		return CategoryContact, "name", role
	}

	// IANA TLD format (.com_com, .cn_cn, .int, .swiss): the line "contact: administrative"
	// is a section marker, not a name. Treat it as a sectionheader so subsequent
	// fields populate the right contact role.
	if strings.TrimSpace(lower) == "contact" {
		v := strings.ToLower(strings.TrimSpace(value))
		switch v {
		case "administrative", "admin":
			return "contact", "sectionheader", "admin"
		case "technical", "tech":
			return "contact", "sectionheader", "tech"
		case "billing":
			return "contact", "sectionheader", "billing"
		case "registrant":
			return "contact", "sectionheader", "registrant"
		}
	}

	// .eu/.dk/.tk-style: bare contact-role header with empty value. Emit a
	// sectionheader so the splitter labels the section. Includes the .tk
	// "Owner contact:" / "Admin contact:" / "Tech contact:" / "Billing contact:"
	// short forms (Freenom .tk format), the .it "Technical Contacts" plural
	// form, and the bare ".it" Registrar header that introduces a registrar
	// info block.
	if value == "" {
		switch strings.TrimSpace(lower) {
		case "technical", "tech contact", "technical contacts":
			return "contact", "sectionheader", "tech"
		case "administrative", "admin contact":
			return "contact", "sectionheader", "admin"
		case "billing":
			return "contact", "sectionheader", "billing"
		case "titular": // .bo format, as are the next three
			return CategoryContact, "sectionheader", RoleRegistrant
		case "contacto administrativo":
			return CategoryContact, "sectionheader", RoleAdmin
		case "contacto tecnico":
			return CategoryContact, "sectionheader", RoleTech
		case "contacto financiero":
			return CategoryContact, "sectionheader", RoleBilling
		case "owner contact":
			return "contact", "sectionheader", "registrant"
		case "registrar":
			// .it format: bare "Registrar" header (no value) introduces a
			// keyed sub-block (Organization/Name/Web/...). Emit a registrar-
			// category sectionheader so the parser splits the section here
			// and inferSectionType can type the resulting section as
			// SectionRegistrar via its existing "registrar" keyword check.
			return CategoryRegistrar, "sectionheader", ""
		}
	}

	if prefix, rest, ok := strings.Cut(lower, "-"); ok {
		if role, ok := hyphenatedContactPrefixes[prefix]; ok {
			if fieldName, ok := lookupField(contactPrefixedFieldMap, rest); ok {
				return CategoryContact, fieldName, role
			}
		}
	}

	// First, check for contact type prefixes and strip them.
	// IMPORTANT: longer prefixes first to avoid partial matches
	// (e.g., "registrant contact " before "registrant ").
	contactPrefixes := []struct {
		prefix string
		cType  ContactRole
	}{
		{"registrant contact ", RoleRegistrant}, // .au, .hk format
		{"administrative contact ", RoleAdmin},  // .hk format
		{"technical contact ", RoleTech},        // .hk format
		{"admin contact ", RoleAdmin},           // .au format
		{"tech contact ", RoleTech},             // .au format
		{"billing contact ", RoleBilling},       // .au format
		{"registry registrant ", RoleRegistrant},
		{"registry admin ", RoleAdmin},
		{"registry tech ", RoleTech},
		{"registry billing ", RoleBilling},
		{"administrative ", RoleAdmin}, // older .asia format
		{"technical ", RoleTech},
		{"registrant ", RoleRegistrant},
		{"admin ", RoleAdmin},
		{"ac ", RoleAdmin}, // .kr format ("AC E-Mail", "AC Phone Number")
		{"tech ", RoleTech},
		{"billing ", RoleBilling},
	}
	for _, p := range contactPrefixes {
		if strings.HasPrefix(lower, p.prefix) {
			contactType = p.cType
			lower = strings.TrimPrefix(lower, p.prefix)
			break
		}
	}

	// Handle reference fields (.at, .br) — see handleFieldMap in field_maps.go.
	// But if it's a bare contact header with empty value, treat as section header.
	if hType, ok := handleFieldMap[lower]; ok {
		if value == "" && (lower == "registrant" || lower == "administrative contact" || lower == "technical contact" || lower == "billing contact") {
			return CategoryContact, "sectionheader", ContactRole(hType)
		}
		return CategoryHandle, hType, ""
	}

	// If we detected a contact prefix, skip domain/registrar and go straight to contact fields.
	if contactType != "" {
		if fieldName, ok := lookupField(contactPrefixedFieldMap, lower); ok {
			return "contact", fieldName, contactType
		}
		// .hk format has section headers like "Registrant Contact Information:" with empty values.
		if lower == "information" {
			return "contact", "sectionheader", contactType
		}
		// .tw format has bare contact headers like "Registrant:" or "Administrative Contact:".
		if lower == "" || strings.TrimSpace(lower) == "" {
			return "contact", "sectionheader", contactType
		}
		// Contact prefix detected but field not recognized — skip it.
		return "", "", ""
	}

	// Special fields for registrant organization.
	if lower == "owner" { // .br format
		return "registrantorg", "organization", ""
	}
	// .jp bracketed format: "[Network Service Name]" uniquely identifies the registrant.
	// (Bare "organization"/"organisation" stays as a section-based contact field so
	// section formats like .at keep working — see post-processing in the extractor.)
	if lower == "network service name" {
		return "registrantorg", "organization", ""
	}
	// "state" is ambiguous between domain status (.ru/.ee: "REGISTERED, DELEGATED",
	// "ok") and contact province (.tk: "California"). Disambiguate by value:
	// short lowercase tokens or all-uppercase comma lists are status; anything
	// else is a province.
	if lower == "state" {
		v := strings.TrimSpace(value)
		if looksLikeDomainStatus(v) {
			return CategoryDomain, "status", ""
		}
		return CategoryContact, "province", ""
	}

	// .ac.uk "Registered For:" names the organization that holds the domain.
	if lower == "registered for" {
		return "registrantorg", "organization", ""
	}
	// .se "holder: <handle>" identifies the registrant by handle/name.
	if lower == "holder" {
		return "registrantorg", "organization", ""
	}
	// .ru "admin-contact: <url-or-name>" identifies the administrative contact.
	if strings.TrimSpace(lower) == "admin-contact" {
		return "contact", "name", "admin"
	}
	// Note: bare "registrant" field is tricky and handled in the extractor based on
	// value characteristics (.au → org, .jp → name, others → handle reference).

	// Domain fields — see domainFieldMap in field_maps.go.
	if fieldName, ok := domainFieldMap[lower]; ok {
		return "domain", fieldName, ""
	}

	// Registrar fields — see registrarFieldMap in field_maps.go.
	if fieldName, ok := lookupRegistrarField(lower); ok {
		return "registrar", fieldName, ""
	}

	// Special case: bare "Registrar:" with the actual company name.
	if lower == "registrar" {
		return "registrar", "name", ""
	}

	// Contact fields without prefix (section-based format) — see
	// contactUnprefixedFieldMap in field_maps.go.
	if fieldName, ok := contactUnprefixedFieldMap[lower]; ok {
		return "contact", fieldName, ""
	}

	// Not a relevant field.
	return "", "", ""
}
