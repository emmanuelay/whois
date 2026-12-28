package whois

import "strings"

// Field-classification lookup tables.
//
// These used to be allocated as map literals inside classifyField, which meant
// ~150 entries were re-built on every parsed line. Hoisted here so the
// classifier is allocation-free in the hot path.
//
// IMPORTANT: lookups happen via lower-cased keys; keep entries lower-cased.
//
// =============================================================================
// FORMAT-FAMILY TAXONOMY (cross-reference with FORMATS.md)
// =============================================================================
//
// Per-line `// .xx format` breadcrumbs below tell you WHICH TLD added a given
// alias. The taxonomy below tells you WHAT FAMILY that TLD belongs to so you
// know whether a fix will affect 1 TLD or 19. Adding a new alias for a member
// of a wide family (e.g. RIPE-RPSL) usually fixes multiple test fixtures.
//
//   ICANN-EPP-Registrar (40+ TLDs):
//     com net org info biz tel jobs mobi museum name pro travel cat coop xxx
//     aero asia berlin cymru london sexy swiss top love scot wales io cc tv ws
//   RIPE-RPSL (19 TLDs):
//     se dk nl at ch de fi ru br fr by ua ee it hu sk cz pl ro
//   JPRS-Bracketed:        jp + xn--fiqs8s + xn--mgba3a4f16a
//   NIC.AT-Handle:         at (RIPE variant with strict postal-code-then-city)
//   IRTLD-Block:           in ir kz mo tk
//   CoCCA-EPP-Enhanced:    cx hm gg je as
//   NeuStar-Registry:      tw
//   Dotted-Key:            kr
//   EURid-Disclosure:      eu
//   HKIRC:                 hk
//   ChinaNet-CNNIC:        cn
//   RNIDS-Serbian:         rs
//   TKIS-Freenom:          tk
//   Minimal-Registry:      hm + a few legacy
//
// Failing fixtures cluster by family, not by TLD — see FORMATS.md and the
// knownFailing list in extractor_test.go.

// handleFieldMap maps full-key contact handle references (".at: tech-c", ".jp:
// administrative contact") to the role they represent.
var handleFieldMap = map[string]string{
	"registrant":             "registrant",
	"owner-c":                "registrant", // .br format
	"holder-c":               "registrant", // .fr/.wf/.yt format
	"tech-c":                 "tech",
	"admin-c":                "admin",
	"billing-c":              "billing",
	"bill-c":                 "billing", // .ir format
	"zone-c":                 "zone",
	"administrative contact": "admin",   // .jp bracketed format
	"technical contact":      "tech",    // .jp bracketed format
	"billing contact":        "billing", // .jp bracketed format
}

// baseContactFieldMap is the shared lookup that BOTH the prefixed and the
// unprefixed contact maps inherit. Anything universal across formats —
// "name", "organization", "phone", "email", postal address fields — lives
// here. Format-specific aliases that only ever appear without a contact
// prefix go in unprefixedContactExtras below; those are folded in at init.
//
// History: there used to be two near-identical maps that drifted whenever
// somebody added a field to one and forgot the other. The base + extras
// pattern makes drift impossible.
var baseContactFieldMap = map[string]string{
	"id":                "id",
	"nic-hdl":           "id",
	"nic-hdl-br":        "id", // .br format
	"handle":            "id",
	"registry id":       "id",
	"name":              "name",
	"personname":        "name",
	"person":            "name", // .br format
	"organization":      "organization",
	"organization name": "organization", // .kz format
	"nic handle":        "id",           // .kz format
	"phone number":      "phone",        // .kz format / .kr format
	"fax number":        "fax",          // .kz format
	"email address":     "email",        // .kz format
	"address":           "street",       // .fr/.kr format
	"zip code":          "postalcode",   // .kr format
	"organisation":      "organization",
	"street":            "street",
	"street address":    "street",
	"city":              "city",
	"state":             "province",
	"province":          "province",
	"state/province":    "province",
	"postal code":       "postalcode",
	"postalcode":        "postalcode",
	"zip":               "postalcode",
	"zipcode":           "postalcode", // .lu format
	"country/economy":   "country",    // older .asia format
	"facsimile number":  "fax",        // older .us/.co format
	"pid":               "id",         // .kg format
	"telephone":         "phone",      // older .sk format
	"country":           "country",
	"phone":             "phone",
	"phone ext":         "phoneext",
	"fax":               "fax",
	"fax-no":            "fax",
	"fax ext":           "faxext",
	"email":             "email",
	"e-mail":            "email",
	"referral url":      "referralurl",
	"url":               "referralurl",
}

// contactPrefixedFieldMap is the base, used by classifyField when a contact
// prefix like "Registrant " has been stripped. Prefixed format keys are
// always normal English; the format-specific extras don't appear with
// prefixes, so the prefixed map is exactly the base.
var contactPrefixedFieldMap = baseContactFieldMap

// domainFieldMap maps top-level domain field keys to canonical field names.
var domainFieldMap = map[string]string{
	"domain name":              "name",
	"domain":                   "name",
	"domain_name":              "name", // .nz format
	"dominio":                  "name", // .bo format
	"domain-name":              "name", // older .sk format
	"nombre de dominio":        "name", // .uy format
	"domainname":               "name", // .lu format
	"registry domain id":       "id",
	"domain id":                "id", // .cn format
	"roid":                     "id", // .cn format
	"id":                       "id",
	"whois server":             "whoisserver",
	"registrar whois server":   "whoisserver",
	"registry whois server":    "whoisserver", // .ai format
	"whois":                    "whoisserver", // .pl format
	"whois database responses": "whoisserver", // .pl format
	"status":                   "status",
	"domain status":            "status",
	"domaintype":               "status", // .lu format
	"domain-status":            "status", // older .sk format
	"estatus del dominio":      "status", // .uy format
	"registry status":          "status", // .укр format
	"query_status":             "status", // .nz format
	// "state" used to be hard-mapped to status here for .ru/.ee, but .tk has
	// "State: California" (a province). The disambiguation is now in
	// classifyField, value-based.
	"registration status":                    "status", // .uk format
	"name server":                            "nameserver",
	"name servers":                           "nameserver", // .edu format (header)
	"name servers information":               "nameserver", // .hk format (header)
	"name server information":                "nameserver", // .bg format (header)
	"domain servers":                         "nameserver", // .tr format (header)
	"name servers in the listed order":       "nameserver", // .kg format (header)
	"servers":                                "nameserver", // .ac.uk format (header)
	"nameserver":                             "nameserver",
	"nameservers":                            "nameserver", // .pl format
	"nserver":                                "nameserver",
	"ns-list":                                "nameserver",  // .yt/.fr format
	"hostname":                               "nameserver",  // .dk format
	"primary server":                         "nameserver",  // .kz format
	"secondary server":                       "nameserver",  // .kz format
	"domain created":                         "createddate", // .kz format
	"host name":                              "nameserver",  // .kr format
	"dns":                                    "nameserver",  // .rs format
	"ns_name_01":                             "nameserver",  // .nz format
	"ns_name_02":                             "nameserver",
	"ns_name_03":                             "nameserver",
	"ns_name_04":                             "nameserver",
	"ns_name_05":                             "nameserver",
	"ns_name_06":                             "nameserver",
	"domain nameservers":                     "nameserver", // .nl format
	"domain servers in listed order":         "nameserver", // .tw format
	"dnssec":                                 "dnssec",
	"dsl-id":                                 "dnssec", // .wf/.fr format
	"created date":                           "createddate",
	"creation date":                          "createddate",
	"created on":                             "createddate",
	"created":                                "createddate",
	"registration time":                      "createddate", // .cn format
	"domain create date":                     "createddate", // .asia format
	"domain registration date":               "createddate", // .us format
	"activated on":                           "createddate", // .bg format
	"assigned":                               "createddate", // .il format
	"registered on":                          "createddate",
	"registered":                             "createddate", // .dk format
	"registration date":                      "createddate", // .ir format
	"record created on":                      "createddate", // .tw format
	"domain record activated":                "createddate", // .edu format
	"domain name commencement date":          "createddate", // .hk format
	"first registration date":                "createddate", // .ch format
	"registered date":                        "createddate", // .jp format
	"connected date":                         "createddate", // .jp format
	"record created":                         "createddate", // .hu format
	"domain registered":                      "createddate", // .tk format
	"created at":                             "createddate",
	"registered at":                          "createddate",
	"fecha de registro":                      "createddate", // .bo format
	"fecha de creacion":                      "createddate", // .uy format
	"ultima actualizacion":                   "updateddate", // .uy format
	"entry created":                          "createddate", // .ac.uk format
	"entry updated":                          "updateddate", // .ac.uk format
	"updated date":                           "updateddate",
	"update date":                            "updateddate", // .by format
	"domain last updated date":               "updateddate", // .asia/.us format
	"last updated":                           "updateddate",
	"last updated on":                        "updateddate",
	"record last updated on":                 "updateddate", // .kg format
	"last update":                            "updateddate", // .fr format
	"last-update":                            "updateddate", // .wf/.fr format
	"last-updated":                           "updateddate", // .ir format
	"updated":                                "updateddate", // .sk format
	"last updated date":                      "updateddate", // .kr format
	"domain_datelastmodified":                "updateddate", // .nz format
	"modification date":                      "updateddate", // .rs format
	"last modified":                          "updateddate", // .au format
	"modified date":                          "updateddate",
	"modified":                               "updateddate", // .by format
	"changed":                                "updateddate",
	"domain record last updated":             "updateddate", // .edu format
	"expiration date":                        "expirationdate",
	"expires on":                             "expirationdate",
	"expiry date":                            "expirationdate",
	"expiration time":                        "expirationdate", // .cn format
	"domain expiration date":                 "expirationdate", // .asia/.us format
	"expires at":                             "expirationdate", // .bg format
	"validity":                               "expirationdate", // .il format
	"registry expiry date":                   "expirationdate",
	"registrar registration expiration date": "expirationdate",
	"expires":                                "expirationdate", // .dk format
	"expiry":                                 "expirationdate",
	"expire":                                 "expirationdate",
	"expire date":                            "expirationdate", // .it format
	"exp date":                               "expirationdate", // .th format (moph.go.th)
	"record expires on":                      "expirationdate", // .tw format
	"domain expires":                         "expirationdate", // .edu format
	"paid-till":                              "expirationdate", // .ru format
	"free-date":                              "expirationdate", // .ru format
	"renewal date":                           "expirationdate", // .pl format
	"valid until":                            "expirationdate", // .sk format
	"valid-date":                             "expirationdate", // older .sk format
	"dns_name":                               "nameserver",     // older .sk format
	"expire-date":                            "expirationdate", // .ir format
	"record will expire on":                  "expirationdate", // .tk format
	"fecha de vencimiento":                   "expirationdate", // .bo format
}

// registrarFieldMap maps registrar-prefixed (and a few unprefixed) field keys
// to the registrar-contact field name. Bare "registrar" is handled separately
// in classifyField because some TLDs use it as a registry reference.
var registrarFieldMap = map[string]string{
	"registrar name":                   "name", // .au format
	"registered by":                    "name", // .ac.uk format
	"sponsoring registrar":             "name", // .cn format
	"current registar":                 "name", // .kz format (sic — typo in registry output)
	"authorized agency":                "name", // .kr format
	"registration service provider":    "name", // .tw format
	"registrar url":                    "url",
	"registrar-url":                    "url", // .si format (hyphenated)
	"registration service url":         "url", // .tw format
	"url":                              "url", // .uk format (appears after Registrar)
	"referral url":                     "url", // .ro format
	"referralurl":                      "url",
	"www":                              "url", // .fi format
	"registrar iana id":                "id",
	"sponsoring registrar iana id":     "id", // .cc format
	"registrar id":                     "id",
	"registrar abuse contact email":    "email",
	"registrar abuse contact phone":    "phone",
	"registrar phone":                  "phone",  // .ch format
	"registrar email":                  "email",  // .ch format
	"registrar street":                 "street", // .ch format
	"registrar street address":         "street", // .ma format (pleg.ma)
	"registrar fax":                    "fax",    // .cx format
	"registrar country":                "country",
	"registrar state/province":         "province",
	"registrar organization":           "name", // older CentralNic format
	"registrar address":                "street",
	"registrar website":                "url",   // .lt format
	"registrado por":                   "name",  // .uy format
	"registrar abuse email":            "email", // .sr format
	"registrar customer service email": "email", // .tc format
	"registrar city":                   "city",
	"registrar postal code":            "postalcode",
	"registrar_name":                   "name", // .nz format
	"registrar_address1":               "street",
	"registrar_city":                   "city",
	"registrar_postalcode":             "postalcode",
	"registrar_country":                "country",
	"registrar_phone":                  "phone",
	"registrar_fax":                    "fax",
	"registrar_email":                  "email",
	"registrar contact information":    "email", // .hk format
	"website":                          "url",   // .fr/.wf/.yt format
	"registrar www":                    "url",   // .pl format (.pl nazwa uses "registrar www: www.nazwa.pl")
	"web":                              "url",   // .it format (Registrar block: "Web: https://www.register.it")
}

// hyphenatedContactPrefixes are the prefixes of keys such as "admin-city". They
// count only if the rest is in contactPrefixedFieldMap, which leaves handle
// references such as "admin-c" alone.
var hyphenatedContactPrefixes = map[string]ContactRole{
	"owner":      RoleRegistrant, // .vg format
	"registrant": RoleRegistrant, // .st format, as are the next three
	"admin":      RoleAdmin,
	"tech":       RoleTech,
	"billing":    RoleBilling,
	"org":        RoleRegistrant, // .lu format, as are the next three
	"adm":        RoleAdmin,
	"tec":        RoleTech,
	"bil":        RoleBilling,
}

// lookupField returns the field that key stands for in fields. Address lines
// may be numbered: "street1", "address 2".
func lookupField(fields map[string]string, key string) (string, bool) {
	if field, ok := fields[key]; ok {
		return field, true
	}
	unnumbered := strings.TrimSpace(strings.TrimRight(key, "123456789"))
	if unnumbered != key && fields[unnumbered] == "street" {
		return "street", true
	}
	return "", false
}

// lookupRegistrarField is lookupField for registrarFieldMap. It also accepts
// "Sponsoring Registrar City" and "registrar-city" for "registrar city".
func lookupRegistrarField(key string) (string, bool) {
	if field, ok := lookupField(registrarFieldMap, key); ok {
		return field, true
	}
	key = strings.TrimPrefix(key, "sponsoring ")
	if rest, ok := strings.CutPrefix(key, "registrar-"); ok {
		key = "registrar " + rest
	}
	return lookupField(registrarFieldMap, key)
}

// contactUnprefixedFieldMap maps contact field keys for section-based formats
// (where the contact role comes from the enclosing section, not a key prefix).
// Differs from contactPrefixedFieldMap in a few entries (.ee "org id", .fi
// "register number", .hk "company english name", etc).
// unprefixedContactExtras are the contact-field aliases that only ever
// appear in section-based formats — i.e. without a "Registrant "/"Admin "
// prefix because the role comes from the enclosing section. Examples:
// .ee's "org id", .fi's "register number", .hk's bilingual company-name
// fields, .by's "org", etc.
//
// Folded into contactUnprefixedFieldMap below.
var unprefixedContactExtras = map[string]string{
	"org id":               "id",           // .ee format
	"register number":      "id",           // .fi format
	"contact":              "name",         // .fr/.wf/.yt format
	"org":                  "organization", // .by format
	"company english name": "organization", // .hk format
	"company chinese name": "organization", // .hk format
	"company name":         "organization", // .hk format
	"holder english name":  "name",         // .hk format
	"holder chinese name":  "name",         // .hk format
	"given name":           "name",         // .hk format
	"family name":          "name",         // .hk format
	"postal address":       "street",       // .jp format
	"address":              "street",       // .fr/.wf/.yt format
	"zip code":             "postalcode",   // .kr format
	"country code":         "country",      // .sk format
	"nombre":               "name",         // .bo format
	"organizacion":         "organization", // .bo format
	"direccion":            "street",       // .bo format
	"ciudad":               "city",         // .bo format
	"pais":                 "country",      // .bo format
	"telefono":             "phone",        // .bo format

	// .ua "-loc" suffix means "localised value" (the field with the
	// non-Latin glyphs collapsed/transliterated). The non-loc variants
	// usually contain "n/a" placeholders, while the -loc variants hold
	// the actual displayable value. The fixture asserts the -loc values.
	"person-loc":       "name",
	"organization-loc": "organization",
	"address-loc":      "street",
	"postal-code":      "postalcode", // .ua format
	"postal-code-loc":  "postalcode",
	"country-loc":      "country",
}

// contactUnprefixedFieldMap = baseContactFieldMap ∪ unprefixedContactExtras.
// Built once at init so the lookup is allocation-free.
var contactUnprefixedFieldMap = func() map[string]string {
	m := make(map[string]string, len(baseContactFieldMap)+len(unprefixedContactExtras))
	for k, v := range baseContactFieldMap {
		m[k] = v
	}
	for k, v := range unprefixedContactExtras {
		m[k] = v
	}
	return m
}()
