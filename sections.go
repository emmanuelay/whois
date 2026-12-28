package whois

import "strings"

// =============================================================================
// Section pipeline (called from Parser.Parse after ClassifyAST):
//
//   reshapeSections()
//      ├─ tagSections()    type each section + bond {sectionheader} → {data}
//      └─ splitSections()  subdivide sections that contain multiple roles
//
//   dedupSections()        collapse by (type, handle)
//
// Each top-level call has ONE responsibility:
//
//   tagSections   — set Section.Type using handle-matching, header-bonding,
//                   and inference. Pre: untyped raw sections from the parser.
//                   Post: every section has a Type (possibly "Unknown").
//                   Composed of identifySections + mergeHeaderSections, run
//                   in that order because mergeHeaderSections uses the type
//                   identifySections wrote.
//
//   splitSections — produce per-role subsections from sections that contain
//                   multiple contact roles. Pre: typed sections. Post: each
//                   section corresponds to at most one logical role.
//                   Composed of splitSectionsByPrefix (.tw/.edu where one
//                   Domain block contains registrant_*/admin_*/tech_*/ fields)
//                   + splitSectionsAtInlineHeaders (IANA where one block
//                   contains "contact: administrative" markers inline).
//
//   dedupSections — fold sections that ended up with the same (type, handle)
//                   after the reshape phase.
//
// The 5 internal helpers (identifySections, mergeHeaderSections,
// splitSectionsByPrefix, splitSectionsAtInlineHeaders, mergeSameSections)
// remain as discrete units below — they each have well-defined contracts,
// they're independently testable, and combining them into a single walk
// would require duplicating their ordering invariants in one giant function.
// The 2-of-2-of-1 grouping above documents *what* the pipeline does at the
// caller's level of abstraction.
// =============================================================================

// reshapeSections is Phase A: type and split sections.
func (p *Parser) reshapeSections() {
	p.tagSections()
	p.splitSections()
}

// tagSections assigns Section.Type to every section. Composed of two ordered
// steps: identifySections (handle/inference-based typing) followed by
// mergeHeaderSections (which absorbs single-node sectionheader sections into
// the next data section, using the header's already-assigned type).
func (p *Parser) tagSections() {
	p.identifySections()
	p.mergeHeaderSections()
}

// splitSections subdivides sections that contain multiple contact roles.
// Composed of two independent passes — splitSectionsByPrefix (.tw/.edu
// "registrant_name + admin_name + tech_name in one block") and
// splitSectionsAtInlineHeaders (IANA "contact: administrative" markers
// inside one block). The two passes don't interact: a given section either
// uses the prefix style or the inline-header style, never both.
func (p *Parser) splitSections() {
	p.splitSectionsByPrefix()
	p.splitSectionsAtInlineHeaders()
}

// dedupSections is Phase B: collapse sections with the same (type, handle)
// into one — handles formats where the same role appears multiple times in
// the input but should map to a single output.
func (p *Parser) dedupSections() {
	p.mergeSameSections()
}

// identifySections uses handle-matching and other heuristics to identify section types
func (p *Parser) identifySections() {
	if len(p.sections) == 0 {
		return
	}

	// First pass: collect handle references from the first section (usually domain info)
	handles := make(map[string]string) // handle -> role (registrant, tech-c, admin-c, etc.)
	// Track the first handle seen per role. Some formats (.pm/.tf/.wf/.yt) list
	// the same role twice — e.g. "admin-c: GIHU100" then "admin-c: DL534" — and
	// the FIRST handle is the canonical one. We type only that section as the
	// role; later duplicates fall back to inferSectionType (typically Contact).
	firstHandlePerRole := make(map[string]string)

	if len(p.sections) > 0 {
		firstSection := &p.sections[0]

		// Check if this looks like a domain section
		hasDomainField := false
		for _, node := range firstSection.Nodes {
			lowerKey := strings.ToLower(node.Key)

			// Common domain field indicators
			if lowerKey == "domain" || lowerKey == "domain name" {
				hasDomainField = true
				firstSection.Type = "Domain"
			}

			// Collect handle references with priority (registrant > admin > tech > billing)
			if lowerKey == "registrant" || lowerKey == "tech-c" || lowerKey == "admin-c" ||
				lowerKey == "billing-c" || lowerKey == "zone-c" || lowerKey == "holder-c" ||
				lowerKey == "owner-c" {
				// Only store if not already present, OR if new role has higher priority
				if existingRole, exists := handles[node.Value]; exists {
					if rolePriority(lowerKey) > rolePriority(existingRole) {
						handles[node.Value] = lowerKey
					}
				} else {
					handles[node.Value] = lowerKey
				}
				if _, seen := firstHandlePerRole[lowerKey]; !seen {
					firstHandlePerRole[lowerKey] = node.Value
				}
			}
		}

		// If no domain field found but has contact references, still treat as domain section
		if !hasDomainField && len(handles) > 0 {
			firstSection.Type = "Domain"
		}
	}

	// Second pass: match sections by their nic-hdl field
	for i := 1; i < len(p.sections); i++ {
		section := &p.sections[i]

		// .cz starts each block with its handle. Contacts name their registrar
		// and key sets their technical contact, so inferring the type from the
		// field names would go wrong.
		if len(handles) > 0 && len(section.Nodes) > 0 && section.Nodes[0].Value != "" {
			first := section.Nodes[0]
			switch strings.ToLower(first.Key) {
			case "contact":
				section.Handle = first.Value
				section.Type = SectionContact
				if role, found := handles[first.Value]; found && firstHandlePerRole[role] == first.Value {
					section.Type = roleToSectionType(role)
				}
				section.Nodes = section.Nodes[1:] // or the handle becomes part of the name
				continue
			case "nsset", "keyset":
				section.Type = SectionZone
				continue
			}
		}

		// Look for nic-hdl, nic-hdl-br, or handle field
		for _, node := range section.Nodes {
			lowerKey := strings.ToLower(node.Key)

			if lowerKey == "nic-hdl" || lowerKey == "nic-hdl-br" || lowerKey == "handle" {
				section.Handle = node.Value

				// Match against collected handles. Only type the section if
				// this handle is the FIRST one for its role — duplicate
				// admin-c/tech-c lines (.pm/.tf/.wf/.yt) leave their second
				// section as Contact so it doesn't shadow the canonical one.
				if role, found := handles[node.Value]; found {
					if firstHandlePerRole[role] == node.Value {
						section.Type = roleToSectionType(role)
					}
				}
				break
			}
		}

		// If still unknown, try to infer from field names
		if section.Type == "Unknown" {
			section.Type = inferSectionType(section.Nodes)
		}
	}

	// Third pass: if NO section ended up typed Registrant but there's at least
	// one Administrative section, promote the FIRST Administrative to
	// Registrant. .ua and other RIPE-RPSL variants have a single contact
	// section that's actually the registrant — inferSectionType defaults to
	// Administrative because that was the right answer for .jp's lone contact
	// block. The promotion only fires when there's nothing else competing.
	hasRegistrant := false
	for _, s := range p.sections {
		if s.Type == SectionRegistrant {
			hasRegistrant = true
			break
		}
	}
	if !hasRegistrant {
		for i := range p.sections {
			if p.sections[i].Type == SectionAdministrative {
				p.sections[i].Type = SectionRegistrant
				break
			}
		}
	}
}

// rolePriority is a thin wrapper around the canonical RolePriority in
// heuristics.go, kept for compatibility with existing call sites.
func rolePriority(role string) int { return RolePriority(role) }

// roleToSectionType converts a role key to a section type.
func roleToSectionType(role string) SectionType {
	switch strings.ToLower(role) {
	case "registrant", "holder-c", "owner-c":
		return SectionRegistrant
	case "tech-c", "tech":
		return SectionTechnical
	case "admin-c", "admin":
		return SectionAdministrative
	case "billing-c", "billing":
		return SectionBilling
	case "zone-c", "zone":
		return SectionZone
	default:
		return SectionContact
	}
}

// inferSectionType tries to infer section type from field names
func inferSectionType(nodes []ASTNode) SectionType {
	hasPersonName := false
	hasOrgName := false
	hasNicHdl := false

	// First pass: check for nic-hdl which definitively indicates a Contact section
	for _, node := range nodes {
		lowerKey := strings.ToLower(node.Key)
		if strings.Contains(lowerKey, "nic-hdl") {
			hasNicHdl = true
			break
		}
	}

	// If it has nic-hdl (handle), it's a contact section in French format
	// Return early to avoid misclassification from other fields like "registrar:" reference
	if hasNicHdl {
		return "Contact"
	}

	// Second pass: check for other indicators
	for i, node := range nodes {
		lowerKey := strings.ToLower(node.Key)

		if strings.Contains(lowerKey, "person") || strings.Contains(lowerKey, "name") {
			hasPersonName = true
		}
		if strings.Contains(lowerKey, "org") {
			hasOrgName = true
		}

		// Look for explicit contact type indicators
		// For registrar, only match if it's in the first few nodes (index < 3)
		// to avoid false positives from contact sections that reference their registrar
		if strings.Contains(lowerKey, "registrar") && i < 3 {
			return "Registrar"
		}
		if strings.Contains(lowerKey, "registrant") {
			return "Registrant"
		}
		if strings.Contains(lowerKey, "tech") {
			return "Technical"
		}
		if strings.Contains(lowerKey, "admin") {
			return "Administrative"
		}
		if strings.Contains(lowerKey, "billing") {
			return "Billing"
		}
	}

	// If it has person/org fields, it's likely a contact section
	// For formats like .jp that don't use prefixes, default to Administrative
	if hasPersonName || hasOrgName {
		return "Administrative"
	}

	return "Unknown"
}

// splitSectionsByPrefix splits sections based on field name prefixes
// This handles formats like .ac where there are no blank lines between sections
func (p *Parser) splitSectionsByPrefix() {
	newSections := make([]Section, 0)

	for _, section := range p.sections {
		// Try to split this section by prefix
		splitSections := p.trySplitSection(section)
		newSections = append(newSections, splitSections...)
	}

	p.sections = newSections
}

// trySplitSection attempts to split a section by field name prefixes
func (p *Parser) trySplitSection(section Section) []Section {
	if len(section.Nodes) == 0 {
		return []Section{section}
	}

	// Check if this section has contact-prefixed fields that need splitting
	hasContactPrefixes := false
	if section.Type == "Domain" {
		for _, node := range section.Nodes {
			prefix := detectFieldPrefix(node.Key)
			if prefix != "" {
				hasContactPrefixes = true
				break
			}
		}
	}

	// Don't split sections that are already properly typed (e.g., .hk format with explicit headers)
	// Only split "Unknown" sections or Domain sections with contact prefixes (.tw/.edu format)
	if section.Type != "Unknown" && section.Type != "" && !hasContactPrefixes {
		return []Section{section}
	}

	// Group nodes by their prefix
	type prefixGroup struct {
		prefix string
		nodes  []ASTNode
		start  int
	}

	groups := []prefixGroup{}
	currentPrefix := ""
	currentNodes := []ASTNode{}
	startIdx := 0

	for i, node := range section.Nodes {
		prefix := detectFieldPrefix(node.Key)

		if prefix != currentPrefix {
			// Save the previous group
			if len(currentNodes) > 0 {
				groups = append(groups, prefixGroup{
					prefix: currentPrefix,
					nodes:  currentNodes,
					start:  startIdx,
				})
			}
			// Start a new group
			currentPrefix = prefix
			currentNodes = []ASTNode{node}
			startIdx = i
		} else {
			currentNodes = append(currentNodes, node)
		}
	}

	// Add the last group
	if len(currentNodes) > 0 {
		groups = append(groups, prefixGroup{
			prefix: currentPrefix,
			nodes:  currentNodes,
			start:  startIdx,
		})
	}

	// If there's only one group, don't split
	if len(groups) <= 1 {
		return []Section{section}
	}

	// Create sections from groups
	result := []Section{}
	for _, group := range groups {
		sectionType := prefixToSectionType(group.prefix)
		result = append(result, Section{
			Type:   sectionType,
			Nodes:  group.nodes,
			Handle: section.Handle, // Preserve handle if any
		})
	}

	return result
}

// detectFieldPrefix detects the prefix of a field name
// Only returns prefixes for actual contact sections, not all prefixed fields
func detectFieldPrefix(fieldName string) string {
	lower := strings.ToLower(fieldName)

	// Contact section prefixes - these indicate separate sections
	contactPrefixes := []string{
		"registrant ",
		"admin ",
		"administrative contact ",
		"tech ",
		"technical contact ",
		"technical ",
		"billing contact ",
		"billing ",
		"contact ", // .tw msn.tw format
	}
	for _, prefix := range contactPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return prefix
		}
	}

	// Check for "Registry X ID" fields which indicate the start of a contact section
	if strings.HasPrefix(lower, "registry registrant") {
		return "registrant "
	}
	if strings.HasPrefix(lower, "registry admin") {
		return "admin "
	}
	if strings.HasPrefix(lower, "registry tech") {
		return "tech "
	}
	if strings.HasPrefix(lower, "registry billing") {
		return "billing "
	}

	// Note: "Registrar" fields are NOT treated as a separate section prefix
	// They belong to the Domain section unless they're specifically registrar contact info
	// which will be handled by merging logic later

	return "" // No prefix (domain-level field)
}

// prefixToSectionType converts a field prefix to a section type
func prefixToSectionType(prefix string) SectionType {
	switch strings.TrimSpace(strings.ToLower(prefix)) {
	case "registrant":
		return SectionRegistrant
	case "admin":
		return SectionAdministrative
	case "tech", "technical":
		return SectionTechnical
	case "billing":
		return SectionBilling
	case "registrar":
		return SectionRegistrar
	default:
		return SectionDomain
	}
}

// splitSectionsAtInlineHeaders walks each existing section and splits it whenever
// a "sectionheader" node is encountered mid-section. The header's ContactType
// becomes the type of the new sub-section. Used by IANA-style records that put
// "contact: administrative" / "contact: technical" markers inline without blank
// lines between contact roles.
func (p *Parser) splitSectionsAtInlineHeaders() {
	// hasOnlyOrgAddress checks whether a section is the IANA-style "registrant prefix":
	// only organisation/address fields, no name/phone/email — meaning it's not really
	// a contact, just describes the registry/owner.
	hasOnlyOrgAddress := func(s Section) bool {
		if len(s.Nodes) == 0 {
			return false
		}
		for _, n := range s.Nodes {
			if n.FieldCategory != "contact" {
				return false
			}
			switch n.FieldName {
			case "organization", "street":
				// fine
			default:
				return false
			}
		}
		return true
	}

	out := make([]Section, 0, len(p.sections))
	for _, section := range p.sections {
		// IANA-style registrant prefix: an org+address-only section that precedes
		// a sectionheader-bearing section. Retype it as Registrant so the merger
		// doesn't fold it into the following Administrative section.
		if hasOnlyOrgAddress(section) {
			s := section
			s.Type = "Registrant"
			out = append(out, s)
			continue
		}
		// Find indices of sectionheader nodes within this section.
		headerIdx := -1
		for i, node := range section.Nodes {
			if node.FieldName == "sectionheader" && node.ContactType != "" {
				headerIdx = i
				break
			}
		}
		if headerIdx < 0 {
			out = append(out, section)
			continue
		}
		// Emit the prefix (before first header) as a Registrant section. IANA-style
		// records (com_com / cn_cn / int_*) put an unlabeled org+address block at
		// the top of the contact area which describes the registrant; the
		// "contact: administrative/technical" markers come after it.
		if headerIdx > 0 {
			prefix := section
			prefix.Nodes = section.Nodes[:headerIdx]
			prefix.Type = "Registrant"
			out = append(out, prefix)
		}
		// Walk remaining nodes, starting a new sub-section at every header.
		var current *Section
		for i := headerIdx; i < len(section.Nodes); i++ {
			n := section.Nodes[i]
			if n.FieldName == "sectionheader" && n.ContactType != "" {
				if current != nil {
					out = append(out, *current)
				}
				current = &Section{Type: roleToSectionType(string(n.ContactType)), Nodes: []ASTNode{}}
				// .sk: "Domain registrant: <handle>" carries the contact's ID in
				// the header value — preserve it as the section handle so
				// extractContactFromSection sets Contact.ID.
				//
				// Guard with LooksLikeHandleID so the IANA-style "contact:
				// administrative" / "contact: technical" role markers (com_com,
				// int_esa.int, swiss_swiss) don't get captured as handles —
				// without this they leak into Contact.ID as the literal role
				// word.
				if v := strings.TrimSpace(n.Value); v != "" && LooksLikeHandleID(v) {
					current.Handle = v
				}
				continue
			}
			if current != nil {
				current.Nodes = append(current.Nodes, n)
			}
		}
		if current != nil {
			out = append(out, *current)
		}
	}
	p.sections = out
}

// mergeSameSections merges all sections with the same type and handle
func (p *Parser) mergeSameSections() {
	if len(p.sections) <= 1 {
		return
	}

	// Group sections by type+handle while preserving order of first occurrence
	// Use composite key: "Type|Handle" to merge sections with both same type and handle
	sectionMap := make(map[string]*Section)
	sectionOrder := []string{}

	for _, section := range p.sections {
		// Create composite key: Type + Handle (handle can be empty for non-contact sections)
		key := string(section.Type) + "|" + section.Handle

		if existing, found := sectionMap[key]; found {
			// For sections with handles (like French format contacts), duplicates are often
			// identical repeated blocks. Only merge if they have different handles or no handle.
			// Otherwise skip to avoid duplicate data (.yt, .tf formats)
			if section.Handle == "" {
				// No handle, safe to merge nodes
				existing.Nodes = append(existing.Nodes, section.Nodes...)
			}
			// If handle exists, skip this duplicate section entirely
		} else {
			// First occurrence of this type+handle combination
			sectionCopy := section
			sectionMap[key] = &sectionCopy
			sectionOrder = append(sectionOrder, key)
		}
	}

	// Rebuild sections list in order
	merged := []Section{}
	for _, key := range sectionOrder {
		merged = append(merged, *sectionMap[key])
	}

	p.sections = merged
}

// mergeHeaderSections merges single-node header sections with the following data section
// This handles .hk format where headers like "Registrant Contact Information:" are in separate sections
func (p *Parser) mergeHeaderSections() {
	if len(p.sections) <= 1 {
		return
	}

	merged := []Section{}
	i := 0
	for i < len(p.sections) {
		section := p.sections[i]

		// Check if this is a single-node section with a "sectionheader" field
		if len(section.Nodes) == 1 && section.Nodes[0].FieldName == "sectionheader" {
			// This is a header section - merge with next section if it exists
			if i+1 < len(p.sections) {
				nextSection := p.sections[i+1]
				// Merge: use the header's type, but include both header and data nodes
				merged = append(merged, Section{
					Type:   section.Type, // Use header's type
					Handle: nextSection.Handle,
					Nodes:  append(section.Nodes, nextSection.Nodes...),
				})
				i += 2 // Skip both sections
				continue
			}
		}

		// Not a header section or no next section - keep as is
		merged = append(merged, section)
		i++
	}

	p.sections = merged
}
