package whois

// SectionType is the role assigned to a parsed Section by identifySections,
// inferSectionType, and the various split/merge passes. Use the constants
// below — string literals are still accepted (untyped constants convert
// implicitly) but the types document the closed set of valid values.
type SectionType string

// Known section types. Anything not in this set is "Unknown".
const (
	SectionUnknown        SectionType = "Unknown"
	SectionDomain         SectionType = "Domain"
	SectionRegistrar      SectionType = "Registrar"
	SectionRegistrant     SectionType = "Registrant"
	SectionAdministrative SectionType = "Administrative"
	SectionTechnical      SectionType = "Technical"
	SectionBilling        SectionType = "Billing"
	SectionZone           SectionType = "Zone"
	SectionContact       SectionType = "Contact"
)

// FieldCategory is the high-level bucket assigned to each AST node by
// classifyField — it tells the extractor which destination struct
// (Domain/Contact/etc) to populate.
type FieldCategory string

const (
	CategoryNone          FieldCategory = ""
	CategoryDomain        FieldCategory = "domain"
	CategoryRegistrar     FieldCategory = "registrar"
	CategoryContact       FieldCategory = "contact"
	CategoryHandle        FieldCategory = "handle"
	CategoryRegistrantOrg FieldCategory = "registrantorg"
)

// ContactRole identifies which contact slot a contact-category node belongs
// to. The empty value means "section-based" (the role comes from the
// enclosing Section.Type rather than from a key prefix).
type ContactRole string

const (
	RoleNone       ContactRole = ""
	RoleRegistrant ContactRole = "registrant"
	RoleAdmin      ContactRole = "admin"
	RoleTech       ContactRole = "tech"
	RoleBilling    ContactRole = "billing"
	RoleZone       ContactRole = "zone"
)

// WhoisInfo, Domain and Contact are derived from struct.go in
// github.com/likexian/whois-parser, Copyright Li Kexian, Apache License 2.0,
// and have been modified. See THIRD_PARTY_NOTICES.md.

// WhoisInfo storing domain whois info
type WhoisInfo struct {
	// Status reflects the high-level classification of the source response
	// (see ResponseStatus). When Status != StatusOK the contact / domain
	// fields will typically be empty — the response was a not-found notice,
	// throttle message, or other non-record body — and consumers should
	// treat the absence of data as expected rather than as a parser failure.
	Status         ResponseStatus `json:"status,omitempty"`
	Domain         *Domain        `json:"domain,omitempty"`
	Registrar      *Contact       `json:"registrar,omitempty"`
	Registrant     *Contact       `json:"registrant,omitempty"`
	Administrative *Contact       `json:"administrative,omitempty"`
	Technical      *Contact       `json:"technical,omitempty"`
	Billing        *Contact       `json:"billing,omitempty"`
}

// Domain storing domain name info.
//
// Date fields are stored as the source string. Most registrars emit ISO-8601;
// some emit registry-specific forms ("before 1 January 1996", "12/18/2001").
// Consumers that need a structured time.Time should call time.Parse on the
// string. The codebase used to expose both a *DateInTime *time.Time field and
// the source string side-by-side, but for the common case both held the same
// instant in different forms — confusing and bandwidth-wasting.
type Domain struct {
	ID             string   `json:"id,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	Punycode       string   `json:"punycode,omitempty"`
	Name           string   `json:"name,omitempty"`
	Extension      string   `json:"extension,omitempty"`
	WhoisServer    string   `json:"whois_server,omitempty"`
	Status         []string `json:"status,omitempty"`
	NameServers    []string `json:"name_servers,omitempty"`
	DNSSec         bool     `json:"dnssec,omitempty"`
	CreatedDate    string   `json:"created_date,omitempty"`
	UpdatedDate    string   `json:"updated_date,omitempty"`
	ExpirationDate string   `json:"expiration_date,omitempty"`
}

// Contact storing domain contact info
type Contact struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	Organization string `json:"organization,omitempty"`
	Street       string `json:"street,omitempty"`
	City         string `json:"city,omitempty"`
	Province     string `json:"province,omitempty"`
	PostalCode   string `json:"postal_code,omitempty"`
	Country      string `json:"country,omitempty"`
	Phone        string `json:"phone,omitempty"`
	PhoneExt     string `json:"phone_ext,omitempty"`
	Fax          string `json:"fax,omitempty"`
	FaxExt       string `json:"fax_ext,omitempty"`
	Email        string `json:"email,omitempty"`
	ReferralURL  string `json:"referral_url,omitempty"`
}
