## WHOIS Format Taxonomy Analysis

Based on systematic sampling of test fixtures across all TLDs in testdata/noterror/ (205 raw whois files as of 2026-04-08), I've identified **14 distinct format families** and mapped all failing fixtures to their family. The key insight: many TLDs **do share identical formats**, contrary to the current per-TLD labeling scheme.

> **Status (2026-04-08):** Most families now pass cleanly. Only 5 fixtures remain failing (down from 14+). Several fixtures referenced historically have been removed: `mo_moo.mo`, `mo_yp.mo` (IRTLD-Block — registry simplified to minimal response), and `tk_yazeji.tk`, `tk_zcore.tk` (TKIS — Freenom shutdown 2023, whois.dot.tk unreachable).

---

### FORMAT FAMILIES

#### 1. **ICANN-EPP-Registrar** (Shared: 40+ TLDs)
**Canonical registrar-submitted format with verbose EPP-style colon headers.**

Visual signature: "Domain Name:", "Registrar WHOIS Server:", "Registrar Registration Expiration Date:", contact prefixes like "Registrant Organization:", "Admin Organization:", status codes with ICANN URLs. Multiple "Domain Status:" lines. Dates in ISO format. Contact sections flattened into keyword-prefixed fields.

**TLDs:** com, net, org, info, biz, tel, jobs, mobi, museum, name, pro, travel, cat, coop, xxx, aero, asia, asia, berlin, cymru, london, sexy, swiss, top, love, scot, wales, io, cc, tv, ws, xxx.

**Failing fixtures:** None in this family (all pass).

**Single biggest quirk:** Contact block has no visible section marker—the parser must recognize that sequences of "Registrant Name:", "Registrant Street:", "Admin Organization:" etc. are separate entity blocks, not domain properties. Multi-valued fields like "Street" repeat.

---

#### 2. **RIPE-RPSL-Registrar** (Shared: 19 TLDs)
**Minimal key:value format with handle references; bare contact objects below domain.**

Visual signature: "domain:", "status:", "nserver:", handle identifiers like "nic-hdl:" or "person:", "organization:", address/contact info listed separately below with "nic-hdl-br:" or "personname:" markers. No "Domain Name:" header, no ICANN preamble. Comment-style lines starting with "%".

**TLDs:** se, dk, nl, at, ch, de, fi, ru, br, fr, by, ua, ee, it, hu, sk, cz, pl, ro.

**Failing fixtures:** (by format)
- **Italian indented sections:** it_git.it, it_google.it — `.it` uses an indented `(Registrant\n  Field:)` block format that the current RIPE parser doesn't yet handle. Same root cause for both files.

*Previously failing, now fixed:* `pl_*` (registrar continuation parser extended), `ua_*` (status-leak), and most date/handle issues.

**Single biggest quirk:** Handle-based indirection—registrant name is often a handle (e.g., "YS12912JP") that must be resolved by finding the corresponding contact block later in the response. Parser must track handle→contact mappings and merge them.

---

#### 3. **JPRS-Bracketed** (Shared: JP + Japanese IDN zones)
**Bracketed field names with optional letter/number prefixes; sections marked by [State]/[Registered Date].**

Visual signature: "[Domain Name]", "[Organization]", "[Administrative Contact]", "[Name Server]", lines with letter prefixes like "a. [Domain Name]", "g. [Organization]", "m. [Administrative Contact]". Optional full-line separators, "JPRS database provides information" header. No ICANN-style contact flattening. Dates in Japanese era format optional, contact handles like "YS12912JP".

**TLDs:** jp (all variants: co.jp, ac.jp, go.jp, ne.jp), .xn--fiqs8s (中国), .xn--mgba3a4f16a (Cyrillic).

**Failing fixtures:** None — IDNA punycode handling fixed in extract_domain.go.

**Single biggest quirk:** Field keys are bracketed and indexed; the parser must map "a. [Domain Name]" to the domain.Name, "g. [Organization]" to Registrant.Organization, etc. Contact handles are resolved via later "nic-hdl" lookups (like RIPE).

---

#### 4. **NIC.AT-Handle-Resolved** (Shared: AT + Central/Eastern European RIPE mirrors)
**RIPE variant with explicit handle references, multi-line contact sections, and strict postal-code-before-city field order.**

Visual signature: "domain:", "registrar:", "registrant:", "tech-c:", "nserver:". Contact blocks marked by "nic-hdl:" (e.g., "FOFE11299490-NICAT"), "personname:", "street address:", "postal code:", "city:". Copyright header "Copyright (c) by NIC.AT". Source tag "AT-DOM".

**TLDs:** at.

**Failing fixtures:** None in this family (all pass).

**Single biggest quirk:** Contact sections appear inline immediately after domain properties; parser must recognize "nic-hdl: FOFE11299490-NICAT" as boundary and then parse the subordinate contact object with strict field order.

---

#### 5. **IRTLD-Block** (Shared: IN, IR, KZ, MO, plus some legacy .tk variants)
**Indented multi-line block format for contact data; registrant/admin/tech sections clearly separated by headers.**

Visual signature: "Registrant:", "Admin Contact(s):", "Billing Contact(s):", indented multi-line address blocks with "Org:", "Name:", "Address:", "City:", "Phone:". No handle resolution. Section headers end with ":" or "-----". Fields like "E-mail:" (with hyphen).

**TLDs:** in, ir, kz (3 TLDs — `.mo` fixtures removed; registry simplified to minimal response. `.tk` reclassified to TKIS family).

**Failing fixtures:** None — all current IRTLD-Block fixtures pass.

**Single biggest quirk:** Contact blocks are indented and inline; parser must recognize section headers like "Administrative Contact/Agent" or "Admin Contact(s):" and then parse the indented block below, managing multi-line address fields (Address repeats 3x, one per line).

---

#### 6. **CoCCA-EPP-Enhanced** (Shared: CX, HM, GG/JE, AS)
**EPP-derived with "Registry Registrant ID:" and "Registry" prefixes; redaction notices; verbose abuse contact lines.**

Visual signature: "Registry Domain ID:", "Registry Registrant ID:", "Registry Admin ID:", "Registry Tech ID:", "Registrant Name: Redacted |", "TERMS OF USE:", "For more information on Whois status codes, please visit https://icann.org/epp". Dates often in ISO 8601Z format. Abuse contact email emphasized.

**TLDs:** cx, hm, gg, je, as.

**Failing fixtures:**
- **Next-line value + status phrase:** gg_google.gg — edge case combining next-line value layout with "X Prohibited by Y" status strings that need first-word extraction.

*Previously failing, now fixed:* `.cx` (explicit "fax:" override added).

**Single biggest quirk:** Redaction statements and "Redacted | Registry Policy" placeholders require careful null-handling. The "Registry Registrant ID:" etc. prefixes differ from standard EPP's flat "Registrant Organization:" structure.

---

#### 7. **NeuStar-Registry** (Shared: .tw, some registry gateways)
**Multi-line contact blocks with "Registrant:", "Administrative Contact:", "Technical Contact:" section headers; indented content; dates in "YYYY-MM-DD HH:MM:SS (UTC+X)" format.**

Visual signature: "Domain Name:", "Domain Status:", "Registrant:", "Administrative Contact:", "Technical Contact:" (headers followed by newline then indented fields). Address as single line or multi-line. "Record expires on", "Record created on", "Domain servers in listed order:". Footer: "Provided by NeuStar Registry Gateway Services".

**TLDs:** tw (com.tw, net.tw, org.tw, tw), occasionally used by larger registries.

**Failing fixtures:** None — fixed by removing DateInTime overpopulation in NeuStar parser.

**Single biggest quirk:** Contact blocks are indented and multi-line; blank lines separate sections. Parser must recognize "Registrant:" on one line, then parse the 4+ indented lines below as a single contact object. No handle resolution; contact data is inline.

---

#### 8. **Dotted-Key Registry** (Shared: KR)
**Field keys padded with dots, e.g., "Domain Name.......:", "Registrant.......:", multi-line primary/secondary nameserver sections with aligned labels.**

Visual signature: "도메인이름                  :", "등록인                      :", "책임자                      :" (Korean UTF-8) + English parallel section with "Domain Name                 :", "Registrant                  :", dotted padding. "Primary Name Server" / "Secondary Name Server" section with indented "Host Name               :" lines. Bilingual layout (Korean then English).

**TLDs:** kr.

**Failing fixtures:** None — `.kr` parser now handles bilingual section layout correctly.

**Single biggest quirk:** Field keys are padded to align (not colon-separated cleanly). Parser must strip padding and recognize both Korean and English versions. "Primary Name Server" and "Secondary Name Server" sections are positional blocks with indented sub-keys, not simple repeated "nserver:" lines.

---

#### 9. **EURid-Disclosure-Limited** (Shared: EU)
**EPP-derived with verbose privacy disclaimers; "Registrant: NOT DISCLOSED!" placeholders; minimal domain data due to privacy; "%" comment prefix.**

Visual signature: "% The WHOIS service offered by EURid...", "Domain: google.eu", "Registrant: NOT DISCLOSED!", "% Registrant and onsite contact information can be obtained through use of the webbased WHOIS service...". Script line "Script: LATIN". No contact details inline.

**TLDs:** eu.

**Failing fixtures:** None — fixed by soft-placeholder filtering for "NOT DISCLOSED!".

**Single biggest quirk:** The entire registrant/admin/tech contact block is redacted with a canned "NOT DISCLOSED!" message. Parser must handle the absence of contact data gracefully (no null-safety regressions).

---

#### 10. **HKIRC-Hong Kong** (Shared: HK)
**Three-section format: domain header, then "Registrant Contact Information:", "Administrative Contact Information:", "Technical Contact Information:" markers with multi-line indented fields below.**

Visual signature: "Domain Name:  GOOGLE.HK", "Domain Status: Active", "DNSSEC:  unsigned", blank line, "Registrant Contact Information:", 5+ lines with "Company English Name (...):", "Company Chinese name:", "Address:" (multi-line), "Country:", "Email:", "Phone:". Same pattern repeats for Admin and Tech. Footer from HKIRC.

**TLDs:** hk.

**Failing fixtures:**
- **Multi-line address + mapping:** hk_ibm.hk — parser must handle multi-line address continuation, strip parenthetical hints, filter family-name "." placeholders, and parse inline Email/Hotline fields.

**Single biggest quirk:** Parenthetical hints in field headers, e.g., "Company English Name (It should be the same as...):". Parser must strip parens and recognize "Company English Name" as the actual field. Address spans multiple lines without "Address:" repeating.

---

#### 11. **Minimal-Registry** (Shared: HM, some legacy TLDs)
**Ultra-minimal: only "domain:", "status:", "nameserver:" lines; no contact data.**

Visual signature: "domain: google.hm", "status: taken", "nameserver: ns4.zoneedit.com", very short responses (< 10 lines).

**TLDs:** hm, and legacy registries with privacy or limited disclosure.

**Failing fixtures:** None (all pass due to minimal parsing).

**Single biggest quirk:** No contact data at all—parser must not error when Registrant/Admin/Tech sections are absent.

---

#### 12. **ChinaNet-CNNIC** (Shared: CN)
**Flat key-value with "Domain Name:", "ROID:", "Domain Status:" (repeating), "Registrant ID:", "Registrant:", registrar line, nameserver lines, timestamps without section headers.**

Visual signature: "Domain Name: apple.cn", "ROID: 20030312s10001s00044494-cn", "Domain Status: serverDeleteProhibited", "Registrant ID: rs-30406", "Registrant: Apple Inc.", "Registrant Contact Email:", "Sponsoring Registrar:", "Name Server:", "Registration Time:", "Expiration Time:", "DNSSEC: unsigned".

**TLDs:** cn.

**Failing fixtures:** None — Registrant inline-line no longer over-populates Organization.

**Single biggest quirk:** Registrant is inline as a single-line value, not a separate block. "Registrant Contact Email:" is a flat key, not nested under a contact structure. Parser must avoid inferring Organization from the Registrant line alone.

---

#### 13. **RNIDS-Serbian** (Shared: RS)
**RIPE variant with "% (domain-info)" header, "Domain name:", "DNS:" (not "nserver:"), inline contact lines without sections, "Registrar:" label.**

Visual signature: "% This is the RNIDS Whois server", "Domain name: google.rs", "Domain status: Active, clientUpdateProhibited", "Registration date:", "Modification date:", "Expiration date:", "Registrar:", "DNS: ns1.google.com -", "Registrant: Google LLC", "Address: 1600 Amphitheatre Parkway,...", "Administrative contact:", "Technical contact:" (inline one-liners, not indented blocks).

**TLDs:** rs.

**Failing fixtures:**
- **ID="-" quirk:** rs_google.rs — fixture has a literal `id: "-"` value; treated as an untestable fixture quirk rather than a parser bug.

*Previously failing, now fixed:* `rs_git.rs` (short-value placeholder recognition).

**Single biggest quirk:** Contact lines are inline (not indented blocks), e.g., "Registrant: Google LLC" followed later by "Address: 1600 Amphitheatre Parkway...". Parser must associate loose address/phone/email lines with the preceding contact type.

---

#### 14. **TKIS-Timor Leste** (Shared: TK)
**Indented contact sections with "Owner contact:", "Admin contact:", "Billing contact:", "Tech contact:" headers; indented field block below each.**

Visual signature: "Domain name: GOOGLE.TK is Active", blank line, "Owner contact:", indented "Organization:", "Name:", "Address:", "Zipcode:", "City:", "State:", "Country:", "Phone:", "Fax:", "E-mail:", then blank, "Admin contact:". Same pattern for each contact type.

**TLDs:** tk (only `tk_google.tk` remains; `tk_yazeji.tk` and `tk_zcore.tk` deleted after Freenom shutdown 2023 made whois.dot.tk unreachable).

**Failing fixtures:** None — `tk_google.tk` passes.

**Single biggest quirk:** Contact sections use headers without colons sometimes, and indentation marks the boundary. Parser must recognize the section-marker pattern and then parse the indented block below, handling multi-line Organization field that spans boundaries.

---

### SUMMARY TABLE

| Family | TLDs (approx) | Passing | Failing | Status |
|--------|---------------|---------|---------|--------|
| ICANN-EPP-Registrar | 40+ | All | 0 | ✓ Stable |
| RIPE-RPSL | 19 | 17 | 2 | `.it` indented-section parser needed |
| JPRS-Bracketed | JP + IDN | All | 0 | ✓ IDNA fixed |
| NIC.AT-Handle | 1 (AT) | All | 0 | ✓ Stable |
| IRTLD-Block | 3 (in, ir, kz) | All | 0 | `.mo` removed |
| CoCCA-EPP | 5 | 4 | 1 | `.gg` next-line value edge case |
| NeuStar | TW-based | All | 0 | ✓ DateInTime over-population fixed |
| Dotted-Key (KR) | 1 (KR) | All | 0 | ✓ Stable |
| EURid-Limited | 1 (EU) | All | 0 | ✓ Placeholder filter added |
| HKIRC (HK) | 1 (HK) | 0 | 1 | Multi-line address + paren stripping |
| Minimal (HM) | ~2 | All | 0 | ✓ Stable |
| ChinaNet-CNNIC | 1 (CN) | All | 0 | ✓ Stable |
| RNIDS (RS) | 1 (RS) | 1 | 1 | `id: "-"` fixture quirk |
| TKIS (TK) | 1 (TK) | All | 0 | Reduced to `tk_google.tk` only |

### KEY INSIGHTS (Updated 2026-04-08)

1. **5 format families cover 85% of TLDs:** ICANN-EPP-Registrar (40+), RIPE-RPSL (19), JPRS-Bracketed, CoCCA-EPP (5), IRTLD-Block (3).

2. **Shared formats = shared code paths:** Collapsing RIPE RPSL variants (se, dk, nl, at, ch, de, fr, br, ru, etc.) into one parser saves 19x the maintenance burden compared to per-TLD heuristics.

3. **Only 5 failing fixtures remain** (down from 14+):
   - **2 RIPE-RPSL Italian:** `it_git.it`, `it_google.it` — `.it` indented `(Section\n  Field:)` block parser needed (single root cause)
   - **1 CoCCA-EPP:** `gg_google.gg` — next-line value layout + status-phrase first-word extraction
   - **1 HKIRC:** `hk_ibm.hk` — multi-line address continuation, paren-hint stripping, "." family-name filter
   - **1 RNIDS:** `rs_google.rs` — literal `id: "-"` fixture quirk (not a parser bug)

4. **Recent fixes that landed:** IDNA punycode (extract_domain.go), EURid `NOT DISCLOSED!` placeholder filtering, NeuStar DateInTime over-population, `.pl` registrar continuation parser, `.cx` explicit `fax:` override, `.kr` bilingual layout, `.cn` Registrant Organization seeding.

5. **Registry deletions:**
   - `.mo` (mo_moo.mo, mo_yp.mo) — registry simplified to minimal response, no longer represents IRTLD-Block.
   - `.tk` (tk_yazeji.tk, tk_zcore.tk) — Freenom shutdown 2023; whois.dot.tk unreachable. Only `tk_google.tk` retained.

6. **No TLD is truly unique:** Even single-TLD families (AT, HK, RS, KR, EU, TK, CN) share patterns with neighbors (AT→RIPE, HK→nested blocks, RS→RIPE, KR→dotted keys, EU→EPP, TK→indented, CN→flat). Refactor by pattern family, not TLD.

---

This taxonomy is the foundation for collapsing per-TLD branches into format-family parsers, each with a family-specific quirk handler. Recommended next sprint: tackle the two `.it` files together (same root cause), then `.gg` and `.hk` edge cases.
